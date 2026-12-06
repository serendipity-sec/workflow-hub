import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { parse } from "acorn";
import test from "node:test";
import { analyzeStatic } from "../dist/analysis/static-engine.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import {
  isSelfWorkflowReference,
  planSubworkflows,
} from "../dist/assessment/assessment-subworkflows.js";
import { analyzeAdvancedRisks } from "../dist/rules/advanced-risks.js";
import { analyzeDefinitionRisks } from "../dist/rules/definition-risks.js";
import { analyzeExecutionEffects } from "../dist/rules/execution-effects.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";
import { analyzeSettings } from "../dist/rules/static-settings.js";
import {
  analyzeNativeInspection,
  runNativeInspection,
} from "../dist/runtime/native-inspection.js";
import { buildServiceReport } from "../dist/service/service-report.js";
import { isCredentialPlaceholder } from "../dist/workflow/credential-placeholder.js";
import { builtinProofs } from "../dist/workflow/js-builtin-proofs.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const encode = (value) => Buffer.from(JSON.stringify(value));
const node = (name, type, typeVersion = 1, parameters = {}, extra = {}) => ({
  id: name,
  name,
  type: type.includes(".") ? type : `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
  ...extra,
});
const chain = (...nodes) => ({
  nodes,
  connections: Object.fromEntries(
    nodes
      .slice(0, -1)
      .map((item, index) => [
        item.name,
        { main: [[{ node: nodes[index + 1].name, type: "main", index: 0 }]] },
      ]),
  ),
});
const gitleaks = {
  tool: "gitleaks",
  version: "8.30.1",
  status: "completed",
  findings: [],
};
const cleanTools = async () => ({
  gitleaks,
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
const findingCodes = (rules) =>
  rules.flatMap((rule) =>
    rule.findings.flatMap((finding) =>
      finding.evidence.map((entry) => entry.code),
    ),
  );
const diagCodes = (rules) =>
  rules.flatMap((rule) => rule.diagnostics.map((item) => item.code));

test("PR91-1: js-builtin-proofs enforces lexical ScopeBounds outside blocks", () => {
  const src = `
    let outer = "abc";
    const ok = outer.trim();
    if ($json.flag) {
      let inner = "xyz";
    }
    const afterBlock = inner.trim();
  `;
  const ast = parse(src, {
    ecmaVersion: "latest",
    allowReturnOutsideFunction: true,
  });
  const proofs = builtinProofs(ast);
  const idents = [];
  const stack = [ast];
  while (stack.length) {
    const cur = stack.pop();
    if (!cur || typeof cur !== "object") continue;
    if (cur.type === "Identifier") idents.push(cur);
    for (const v of Object.values(cur)) {
      if (Array.isArray(v)) stack.push(...v);
      else if (v && typeof v === "object") stack.push(v);
    }
  }
  const okOuterRef = idents.find(
    (id) => id.name === "outer" && id.start > src.indexOf("const ok"),
  );
  const leakedInnerRef = idents.find(
    (id) => id.name === "inner" && id.start > src.indexOf("const afterBlock"),
  );
  assert.ok(okOuterRef);
  assert.equal(proofs.fact(okOuterRef).kind, "string");
  assert.ok(leakedInnerRef);
  assert.equal(proofs.fact(leakedInnerRef).kind, "unknown");
});

test("PR91-2: value-flow preserves disabled paths and flow_alternative_limit past 64 alternatives", () => {
  // 4-stage layered DAG (3 x 4 x 3 x 3 = 108 paths: 72 active, 36 disabled) stays well under edge limits.
  const nodes = [node("Start", "webhook", 2, { path: "p" })];
  const conns = { Start: { main: [[]] } };
  const addLayer = (prefix, count, disabled = false) => {
    const layer = [];
    for (let i = 0; i < count; i++) {
      const n = node(
        `${prefix}_${i}`,
        prefix === "L3" ? "set" : "noOp",
        prefix === "L3" ? 3.4 : 1,
        prefix === "L3"
          ? {
              assignments: {
                assignments: [
                  {
                    id: `${prefix}_${i}`,
                    name: "x",
                    value: "={{ $json.body }}",
                    type: "object",
                  },
                ],
              },
            }
          : {},
        disabled ? { disabled: true } : {},
      );
      nodes.push(n);
      conns[n.name] = { main: [[]] };
      layer.push(n);
    }
    return layer;
  };
  const l1 = addLayer("L1", 3);
  const l2 = addLayer("L2", 4);
  const l3 = [...addLayer("L3", 2, false), ...addLayer("L3D", 1, true)];
  const l4 = addLayer("L4", 3);
  const merge = node("Merge", "noOp", 1);
  nodes.push(merge);
  for (const n of l1)
    conns.Start.main[0].push({ node: n.name, type: "main", index: 0 });
  for (const a of l1)
    for (const b of l2)
      conns[a.name].main[0].push({ node: b.name, type: "main", index: 0 });
  for (const b of l2)
    for (const c of l3)
      conns[b.name].main[0].push({ node: c.name, type: "main", index: 0 });
  for (const c of l3)
    for (const d of l4)
      conns[c.name].main[0].push({ node: d.name, type: "main", index: 0 });
  for (const d of l4)
    conns[d.name].main[0].push({ node: merge.name, type: "main", index: 0 });

  const ctx = createContext(encode({ nodes, connections: conns }));
  const flow = buildValueFlow(ctx);
  const mergeKey = ctx.nodeByName.get("Merge").key;
  const projected = flow.resolve(mergeKey, "={{ $json.x }}");
  assert.ok(projected.diagnosticCodes.includes("flow_alternative_limit"));
  assert.ok(
    projected.paths.some((p) =>
      p.some((k) => ctx.nodeByKey.get(k)?.disabled === true),
    ),
  );
  assert.ok(
    projected.paths.some((p) =>
      p.every((k) => ctx.nodeByKey.get(k)?.disabled !== true),
    ),
  );
  assert.ok(projected.paths.length <= 64);
});

test("CMP-20: SMTP EmailSend allowUnauthorizedCerts detection and negative controls", () => {
  const unsafe = chain(
    node("MailUnsafe", "emailSend", 2, {
      toEmail: "a@example.invalid",
      options: { allowUnauthorizedCerts: true },
    }),
  );
  const unsafeRes = analyzeStatic(encode(unsafe), gitleaks).rules;
  assert.ok(
    findingCodes(unsafeRes).includes("tls_certificate_validation_disabled"),
  );

  const safe = chain(
    node("MailSafe", "emailSend", 2.1, {
      toEmail: "a@example.invalid",
      options: { allowUnauthorizedCerts: false },
    }),
  );
  const safeRes = analyzeStatic(encode(safe), gitleaks).rules;
  assert.equal(
    findingCodes(safeRes).includes("tls_certificate_validation_disabled"),
    false,
  );

  const dyn = chain(
    node("MailDyn", "emailSend", 2, {
      toEmail: "a@example.invalid",
      options: { allowUnauthorizedCerts: "={{ $json.insecure }}" },
    }),
  );
  const dynRes = analyzeStatic(encode(dyn), gitleaks).rules;
  assert.ok(
    diagCodes(dynRes).includes("dynamic_certificate_validation_option"),
  );
});

test("CMP-15 / EVAL-02: credential placeholders are separated from real and synthetic secrets", () => {
  for (const ph of [
    "YOUR_API_KEY",
    "CHANGE-ME-webhook-secret",
    "Bearer <YOUR_TOKEN>",
    "DUBLAB_API_KEY",
    "POSTIZ_API_KEY",
    "PROXY_AUTH",
    "xxxxxxxx",
  ]) {
    assert.equal(isCredentialPlaceholder(ph), true, ph);
  }
  for (const real of [
    "sk-live-1234567890",
    "ghp_1234567890abcdef",
    "secret123",
    "Bearer real-secret-token-99",
    "synthetic-literal",
    "synthetic-placeholder",
    '= {{ "literal" }}',
    "https://user:pass@example.com",
  ]) {
    assert.equal(isCredentialPlaceholder(real), false, real);
  }

  const doc = chain(
    node("Req", "httpRequest", 4.2, {
      url: "https://api.example.invalid/data",
      headerParameters: {
        parameters: [{ name: "Authorization", value: "YOUR_API_KEY" }],
      },
    }),
    node("Real", "noOp", 1, {
      apiKey: "secret-value-with-digits-99",
    }),
  );
  const st = analyzeStatic(encode(doc), gitleaks);
  const secRule = st.rules.find((r) => r.ruleId === "CONTENT_SECRET_CANDIDATE");
  const placeholderFinding = secRule.findings.find(
    (f) => f.evidence[0].code === "credential_placeholder_configured",
  );
  const realFinding = secRule.findings.find(
    (f) => f.evidence[0].code === "literal_credential_field",
  );
  assert.ok(placeholderFinding);
  assert.equal(placeholderFinding.severity, "info");
  assert.equal(placeholderFinding.claim, "configuration");
  assert.ok(realFinding);
  assert.equal(realFinding.severity, "high");
});

test("CMP-14: node parameter references resolve literal params while rejecting dynamic params", () => {
  const fixedDoc = chain(
    node("Trigger", "localFileTrigger", 1, { path: "/srv/shared" }),
    node("Set", "set", 3.4, {
      assignments: {
        assignments: [
          {
            id: "1",
            name: "directory",
            value: "={{ $('Trigger').params.path }}",
            type: "string",
          },
        ],
      },
    }),
    node("Run", "executeCommand", 1, {
      command: "=ls {{ $json.directory }}",
    }),
  );
  const fixedCtx = createContext(encode(fixedDoc));
  const fixedFlow = buildValueFlow(fixedCtx);
  const advFixed = analyzeAdvancedRisks(fixedCtx, fixedFlow);
  assert.equal(
    findingCodes(advFixed).includes("command_dynamic_value_candidate"),
    false,
  );
  assert.equal(
    findingCodes(advFixed).includes("command_external_value_candidate"),
    false,
  );

  const dynDoc = chain(
    node("Web", "webhook", 2, { path: "p" }),
    node("Set", "set", 3.4, {
      assignments: {
        assignments: [
          {
            id: "1",
            name: "dyn",
            value: "={{ $json.body.dir }}",
            type: "string",
          },
        ],
      },
    }),
    node("Set2", "set", 3.4, {
      assignments: {
        assignments: [
          {
            id: "2",
            name: "dir",
            value: "={{ $node['Set'].parameter.dyn }}",
            type: "string",
          },
        ],
      },
    }),
    node("Run", "executeCommand", 1, { command: "=ls {{ $json.dir }}" }),
  );
  const dynCtx = createContext(encode(dynDoc));
  const dynFlow = buildValueFlow(dynCtx);
  const advDyn = analyzeAdvancedRisks(dynCtx, dynFlow);
  assert.ok(findingCodes(advDyn).includes("command_external_value_candidate"));
  assert.ok(
    dynFlow.diagnostics.some(
      (d) => d.code === "node_parameter_reference_unresolved",
    ),
  );
});

test("CMP-12: Set-mapped constant URLs and fixed origin prefixes avoid SSRF authority escalation", () => {
  const fixedDoc = chain(
    node("Start", "manualTrigger", 1),
    node("Set", "set", 3.4, {
      assignments: {
        assignments: [
          {
            id: "1",
            name: "request_url",
            value: "https://api.example.invalid/users",
            type: "string",
          },
        ],
      },
    }),
    node("Http", "httpRequest", 4.4, { url: "={{ $json.request_url }}" }),
  );
  const fixedSt = analyzeStatic(encode(fixedDoc), gitleaks).rules;
  const fixedCtx = createContext(encode(fixedDoc));
  const fixedFlow = buildValueFlow(fixedCtx);
  const fixedMapped = analyzeDefinitionRisks(fixedCtx, fixedFlow);
  assert.equal(
    findingCodes(fixedSt).includes("dynamic_request_authority"),
    false,
  );
  assert.ok(findingCodes(fixedSt).includes("configured_request_destination"));
  assert.equal(
    findingCodes(fixedMapped).includes(
      "http_destination_external_input_candidate",
    ),
    false,
  );
  assert.equal(diagCodes(fixedSt).includes("transport_url_unresolved"), false);

  const prefixDoc = chain(
    node("Web", "webhook", 2, { path: "u" }),
    node("Set", "set", 3.4, {
      assignments: {
        assignments: [
          {
            id: "1",
            name: "base",
            value: "https://api.example.invalid",
            type: "string",
          },
          {
            id: "2",
            name: "id",
            value: "={{ $json.body.id }}",
            type: "string",
          },
        ],
      },
    }),
    node("Http", "httpRequest", 4.4, {
      url: "={{ $json.base }}/items/{{ $json.id }}",
    }),
  );
  const prefixSt = analyzeStatic(encode(prefixDoc), gitleaks).rules;
  assert.equal(
    findingCodes(prefixSt).includes("dynamic_request_authority"),
    false,
  );

  const dynDoc = chain(
    node("Web", "webhook", 2, { path: "u" }),
    node("Http", "httpRequest", 4.4, {
      url: "={{ $json.body.host }}/items",
    }),
  );
  const dynSt = analyzeStatic(encode(dynDoc), gitleaks).rules;
  assert.ok(findingCodes(dynSt).includes("dynamic_request_authority"));
});

test("CMP-11: upstream empty-allowlist throw guard blocks normal HTTP path while adversarial bypasses remain high", () => {
  const guardCode = `
    const approvedHosts = [];
    const value = $json['Landing Page Url'];
    if (typeof value !== 'string' || /[\\\\#\\s]/.test(value)) throw new Error('Invalid');
    const match = value.match(/^https:\\/\\/([a-z0-9.-]+)(?:\\/[^\\s]*)?$/i);
    if (!match || !approvedHosts.includes(match[1].toLowerCase())) throw new Error('Blocked');
    return { json: { url: value } };
  `;
  const blockedDoc = chain(
    node("Form", "formTrigger", 2.2),
    node("Guard", "code", 2, { mode: "runOnceForEachItem", jsCode: guardCode }),
    node("Scrape", "httpRequest", 4.2, { url: "={{ $json.url }}" }),
  );
  const blockedSt = analyzeStatic(encode(blockedDoc), gitleaks).rules;
  assert.equal(
    findingCodes(blockedSt).includes("dynamic_request_authority"),
    false,
  );
  assert.ok(
    findingCodes(blockedSt).includes("upstream_guard_blocks_normal_path"),
  );
  const bCtx = createContext(encode(blockedDoc));
  const bFlow = buildValueFlow(bCtx);
  assert.equal(
    findingCodes(analyzeDefinitionRisks(bCtx, bFlow)).includes(
      "http_destination_external_input_candidate",
    ),
    false,
  );
  assert.equal(
    findingCodes(analyzeExtendedSinks(bCtx, bFlow)).includes(
      "dynamic_recipient_or_destination",
    ),
    false,
  );

  // Adversarial variants that must STILL emit dynamic_request_authority:
  const variants = [
    chain(
      node("Form", "formTrigger", 2.2),
      node("Guard", "code", 2, {
        mode: "runOnceForEachItem",
        jsCode: guardCode.replace(
          "const approvedHosts = [];",
          "const approvedHosts = ['a.example'];",
        ),
      }),
      node("Scrape", "httpRequest", 4.2, { url: "={{ $json.url }}" }),
    ),
    chain(
      node("Form", "formTrigger", 2.2),
      node(
        "Guard",
        "code",
        2,
        { mode: "runOnceForEachItem", jsCode: guardCode },
        { continueOnFail: true },
      ),
      node("Scrape", "httpRequest", 4.2, { url: "={{ $json.url }}" }),
    ),
    chain(
      node("Form", "formTrigger", 2.2),
      node(
        "Guard",
        "code",
        2,
        { mode: "runOnceForEachItem", jsCode: guardCode },
        { disabled: true },
      ),
      node("Scrape", "httpRequest", 4.2, { url: "={{ $json.url }}" }),
    ),
    {
      nodes: [
        node("Form", "formTrigger", 2.2),
        node("Guard", "code", 2, {
          mode: "runOnceForEachItem",
          jsCode: guardCode,
        }),
        node("Web", "webhook", 2, { path: "bypass" }),
        node("Scrape", "httpRequest", 4.2, { url: "={{ $json.url }}" }),
      ],
      connections: {
        Form: { main: [[{ node: "Guard", type: "main", index: 0 }]] },
        Guard: { main: [[{ node: "Scrape", type: "main", index: 0 }]] },
        Web: { main: [[{ node: "Scrape", type: "main", index: 0 }]] },
      },
    },
  ];
  for (const variant of variants) {
    const st = analyzeStatic(encode(variant), gitleaks).rules;
    assert.ok(findingCodes(st).includes("dynamic_request_authority"));
  }
});

test("CMP-13: complex Code isolates order.base from secrets and external input while keeping true leaks", () => {
  const jsCode = `
    const crypto = require('crypto');
    const cfg = $('Config').first().json;
    const item = $('Web').first();
    const raw = item.binary?.data ? Buffer.from(item.binary.data.data, 'base64').toString() : JSON.stringify(item.json.body || {});
    const expected = crypto.createHmac('sha256', cfg.webhook_secret).update(raw).digest('base64');
    if ((item.json.headers?.sig || '') !== expected) throw new Error('Bad sig');
    const o = item.json.body || JSON.parse(raw);
    const order = {
      id: 'ORD-' + (o.id || '1'),
      base: cfg.base,
      leaked: cfg.api_secret,
      received_at: new Date().toISOString()
    };
    const seen = $getWorkflowStaticData('global');
    seen.orders = seen.orders || {};
    order.duplicate = !!seen.orders[order.id];
    seen.orders[order.id] = Date.now();
    return [{ json: order }];
  `;
  const doc = {
    nodes: [
      node("Web", "webhook", 2, { path: "ord" }),
      node("Config", "set", 3.4, {
        assignments: {
          assignments: [
            {
              id: "1",
              name: "base",
              value: "https://api.example.invalid",
              type: "string",
            },
            {
              id: "2",
              name: "webhook_secret",
              value: "CHANGE-ME-secret",
              type: "string",
            },
            {
              id: "3",
              name: "api_secret",
              value: "sk-live-secret-99999",
              type: "string",
            },
          ],
        },
      }),
      node("Norm", "code", 2, { jsCode }),
      node("HttpBase", "httpRequest", 4.4, { url: "={{ $json.base }}/stock" }),
      node("HttpLeak", "httpRequest", 4.4, {
        url: "https://api.example.invalid/send",
        sendBody: true,
        specifyBody: "keypair",
        bodyParameters: {
          parameters: [{ name: "tok", value: "={{ $json.leaked }}" }],
        },
      }),
    ],
    connections: {
      Web: { main: [[{ node: "Config", type: "main", index: 0 }]] },
      Config: { main: [[{ node: "Norm", type: "main", index: 0 }]] },
      Norm: {
        main: [
          [
            { node: "HttpBase", type: "main", index: 0 },
            { node: "HttpLeak", type: "main", index: 0 },
          ],
        ],
      },
    },
  };
  const ctx = createContext(encode(doc));
  const flow = buildValueFlow(ctx);
  const ext = analyzeExtendedSinks(ctx, flow);
  const baseKey = ctx.nodeByName.get("HttpBase").key;
  const leakKey = ctx.nodeByName.get("HttpLeak").key;
  const baseUrlFindings = ext.flatMap((r) =>
    r.findings.filter((f) => f.location.nodeKey === baseKey),
  );
  const leakFindings = ext.flatMap((r) =>
    r.findings.filter((f) => f.location.nodeKey === leakKey),
  );
  assert.equal(
    baseUrlFindings.some((f) =>
      f.evidence.some((e) => e.code === "secret_candidate_transferred"),
    ),
    false,
  );
  assert.ok(
    leakFindings.some((f) =>
      f.evidence.some((e) => e.code === "secret_candidate_transferred"),
    ),
  );
});

test("CMP-16: Python DB-API analyzer detects external/dynamic SQL while sparing parameterized queries", async () => {
  const doc = {
    nodes: [
      node("SqlTool", "@n8n/n8n-nodes-langchain.toolCode", 1.1, {
        language: "python",
        pythonCode:
          "import sqlite3\ncon = sqlite3.connect('app.db')\ncur = con.cursor()\ncur.execute(query)\n",
      }),
      node("ParamTool", "@n8n/n8n-nodes-langchain.toolCode", 1.1, {
        language: "python",
        pythonCode:
          "import sqlite3\ncon = sqlite3.connect('app.db')\ncur = con.cursor()\ncur.execute('SELECT * FROM t WHERE id = ?', (query,))\n",
      }),
      node("DynCode", "code", 2, {
        language: "pythonNative",
        pythonCode:
          "import sqlite3\nwith sqlite3.connect('a.db') as con:\n  con.execute(build_q())\n",
      }),
    ],
    connections: {},
  };
  const pythonExecutable = (() => {
    if (process.env.PYTHON) return process.env.PYTHON;
    for (const cmd of process.platform === "win32"
      ? ["python", "python3"]
      : ["python3", "python"]) {
      try {
        return execFileSync(cmd, ["-c", "import sys; print(sys.executable)"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
        }).trim();
      } catch {
        // Probe next command
      }
    }
    throw new Error("No python executable found for regression test");
  })();
  const ctx = createContext(encode(doc));
  const nativeRes = await runNativeInspection(ctx, {
    modes: ["python"],
    pythonExecutable,
  });
  assert.equal(nativeRes.modes[0].status, "completed");
  const rules = analyzeNativeInspection(ctx, nativeRes);
  const findingsFor = (name) => {
    const key = ctx.nodeByName.get(name).key;
    return rules.flatMap((r) =>
      r.findings.filter((f) => f.location.nodeKey === key),
    );
  };

  const sqlToolF = findingsFor("SqlTool");
  assert.ok(
    sqlToolF.some(
      (f) =>
        f.severity === "info" &&
        f.evidence[0].code === "python_sql_execution_call",
    ),
  );
  assert.ok(
    sqlToolF.some(
      (f) =>
        f.severity === "high" &&
        f.evidence[0].code === "python_external_input_sql_call",
    ),
  );

  const paramF = findingsFor("ParamTool");
  assert.ok(
    paramF.some((f) => f.evidence[0].code === "python_sql_execution_call"),
  );
  assert.equal(
    paramF.some((f) =>
      ["python_external_input_sql_call", "python_dynamic_sql_call"].includes(
        f.evidence[0].code,
      ),
    ),
    false,
  );

  const dynF = findingsFor("DynCode");
  assert.ok(dynF.some((f) => f.evidence[0].code === "python_dynamic_sql_call"));
});

test("CMP-17: Shell supply-chain risk flags unpinned remote build and curl|bash while sparing commit pins", () => {
  const doc = {
    nodes: [
      node("UnpinnedBuild", "executeCommand", 1, {
        command:
          "=git clone https://github.com/org/repo.git\ncd repo\nmake\nmake install\n",
      }),
      node("CurlBash", "executeCommand", 1, {
        command: "curl -fsSL https://example.invalid/install.sh | bash",
      }),
      node("PinnedBuild", "executeCommand", 1, {
        command:
          "git clone https://github.com/org/repo.git && cd repo && git checkout 0123456789abcdef0123456789abcdef01234567 && make install",
      }),
    ],
    connections: {},
  };
  const ctx = createContext(encode(doc));
  const adv = analyzeAdvancedRisks(ctx, buildValueFlow(ctx));
  const byNode = (name) => {
    const k = ctx.nodeByName.get(name).key;
    return adv.flatMap((r) =>
      r.findings
        .filter((f) => f.location.nodeKey === k)
        .map((f) => f.evidence[0].code),
    );
  };
  assert.ok(
    byNode("UnpinnedBuild").includes(
      "command_unpinned_remote_source_build_candidate",
    ),
  );
  assert.ok(
    byNode("CurlBash").includes("command_remote_script_execution_candidate"),
  );
  assert.equal(
    byNode("PinnedBuild").includes(
      "command_unpinned_remote_source_build_candidate",
    ),
    false,
  );
});

test("CMP-18: emailSend and gmail sendAndWait + If(data.approved===true) emit declared approval gate only on true branch", () => {
  const doc = {
    nodes: [
      node("Trig", "emailReadImap", 2.1),
      node("WaitMail", "emailSend", 2.1, {
        operation: "sendAndWait",
        toEmail: "approver@example.invalid",
        subject: "Approve?",
        message: "Body",
      }),
      node("Gate", "if", 2.2, {
        conditions: {
          combinator: "and",
          conditions: [
            {
              operator: {
                type: "boolean",
                operation: "true",
                singleValue: true,
              },
              leftValue: "={{ $json.data.approved }}",
            },
          ],
        },
      }),
      node("SendOk", "emailSend", 2.1, {
        operation: "send",
        toEmail: "dest@example.invalid",
        subject: "OK",
        text: "Approved",
      }),
      node("RejectNotice", "gmail", 2.1, {
        operation: "sendAndWait",
        responseType: "freeText",
        sendTo: "dest@example.invalid",
        subject: "Note",
        message: "Wait input",
      }),
    ],
    connections: {
      Trig: { main: [[{ node: "WaitMail", type: "main", index: 0 }]] },
      WaitMail: { main: [[{ node: "Gate", type: "main", index: 0 }]] },
      Gate: {
        main: [
          [{ node: "SendOk", type: "main", index: 0 }],
          [{ node: "RejectNotice", type: "main", index: 0 }],
        ],
      },
    },
  };
  const ctx = createContext(encode(doc));
  const flow = buildValueFlow(ctx);
  const ext = analyzeExtendedSinks(ctx, flow);
  assert.equal(diagCodes(ext).includes("unsupported_send_operation"), false);
  assert.ok(findingCodes(ext).includes("human_approval_wait_declared"));
  assert.ok(findingCodes(ext).includes("human_input_wait_declared"));

  const eff = analyzeExecutionEffects(ctx, flow);
  assert.equal(
    diagCodes(eff).includes("effect_service_operation_unresolved"),
    false,
  );
  const sendOkKey = ctx.nodeByName.get("SendOk").key;
  const rejectKey = ctx.nodeByName.get("RejectNotice").key;
  const sendOkGate = eff.flatMap((r) =>
    r.findings.filter(
      (f) =>
        f.location.nodeKey === sendOkKey &&
        f.evidence[0].code === "approval_gate_branch_declared",
    ),
  );
  const rejectGate = eff.flatMap((r) =>
    r.findings.filter(
      (f) =>
        f.location.nodeKey === rejectKey &&
        f.evidence[0].code === "approval_gate_branch_declared",
    ),
  );
  assert.equal(sendOkGate.length, 1);
  assert.equal(sendOkGate[0].severity, "info");
  assert.equal(rejectGate.length, 0);
});

test("CMP-19 & EVAL-04: self-workflow reentry and service report command deduplication", async () => {
  const doc = {
    id: "wf-self-1",
    nodes: [
      node("Start", "manualTrigger", 1),
      node("SelfCall", "executeWorkflow", 1.1, {
        workflowId: { __rl: true, mode: "id", value: "={{ $workflow.id }}" },
      }),
      node("ExtCall", "executeWorkflow", 1.1, {
        workflowId: { __rl: true, mode: "id", value: "ext-999" },
      }),
      node("ReEntry", "executeWorkflowTrigger", 1),
      node("Cmd1", "executeCommand", 1, { command: "echo hi" }),
      node("Cmd2", "executeCommand", 1, { command: "echo bye" }),
    ],
    connections: {
      Start: {
        main: [
          [
            { node: "SelfCall", type: "main", index: 0 },
            { node: "ExtCall", type: "main", index: 0 },
          ],
        ],
      },
      ReEntry: { main: [[{ node: "Cmd1", type: "main", index: 0 }]] },
      Cmd1: { main: [[{ node: "Cmd2", type: "main", index: 0 }]] },
    },
  };
  const bytes = encode(doc);
  const ctx = createContext(bytes);
  assert.equal(isSelfWorkflowReference("={{ $workflow.id }}", ctx), true);
  assert.equal(isSelfWorkflowReference("wf-self-1", ctx), true);
  assert.equal(isSelfWorkflowReference("ext-999", ctx), false);

  const planned = planSubworkflows(bytes);
  const selfKey = ctx.nodeByName.get("SelfCall").key;
  const selfLink = planned.links.find((l) => l.caller.nodeKey === selfKey);
  assert.equal(selfLink.status, "cycle");
  assert.equal(selfLink.source, "inline_definition");
  assert.ok(selfLink.codes.includes("subworkflow_self_reentry_static_only"));

  const st = analyzeSettings(ctx);
  assert.ok(findingCodes(st).includes("subworkflow_self_reentry_declared"));
  assert.ok(findingCodes(st).includes("subworkflow_trigger_capability"));
  assert.equal(
    diagCodes(st).includes("builtin_capability_profile_unreviewed"),
    false,
  );

  const assessment = await assessBytes(bytes, {
    collectTools: cleanTools,
    now: "2026-12-06T00:00:00.000Z",
  });
  const rawCmdCount = [
    ...assessment.files[0].base.rules,
    ...assessment.files[0].extensionRules,
  ]
    .flatMap((r) => r.findings)
    .filter(
      (f) => f.evidence[0]?.code === "command_execution_capability",
    ).length;
  assert.equal(rawCmdCount, 4);

  const service = buildServiceReport(assessment);
  const cmdCardCount = [...service.findings, ...service.observations].filter(
    (c) =>
      c.category === "code_execution" &&
      c.location.pointer.endsWith("/parameters/command"),
  ).length;
  assert.equal(cmdCardCount, 2);
  assert.ok(
    service.analysisGaps.some(
      (g) => g.code === "subworkflow_self_reentry_unverified",
    ),
  );
  assert.ok(
    service.analysisGaps.some(
      (g) => g.code === "subworkflow_definition_unresolved",
    ),
  );
});
