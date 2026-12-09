import assert from "node:assert/strict";
import test from "node:test";
import { parse } from "acorn";
import { createContext } from "../dist/workflow/static-context.js";
import { classifyFieldRole } from "../dist/workflow/field-semantics.js";
import {
  hasNoLoggingSurface,
  screenCodeEffects,
} from "../dist/workflow/code-effect-screen.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const ast = (source) =>
  parse(source, { ecmaVersion: "latest", allowReturnOutsideFunction: true });

test("#102: standard webhook, httpRequest, and respondToWebhook options resolve field roles", () => {
  const doc = {
    name: "Field role test",
    nodes: [
      {
        id: "1",
        name: "Hook",
        type: "n8n-nodes-base.webhook",
        typeVersion: 2,
        position: [0, 0],
        parameters: {
          path: "site-check",
          httpMethod: "GET",
          responseMode: "responseNode",
          options: {},
        },
      },
      {
        id: "1b",
        name: "Hook22",
        type: "n8n-nodes-base.webhook",
        typeVersion: 2.2,
        position: [0, 200],
        parameters: {
          path: "site-check",
          httpMethod: "GET",
          responseMode: "responseNode",
          options: {},
        },
      },
      {
        id: "2",
        name: "Fetch",
        type: "n8n-nodes-base.httpRequest",
        typeVersion: 4.2,
        position: [200, 0],
        parameters: {
          url: "https://example.com",
          options: {
            allowUnauthorizedCerts: true,
            response: {
              response: {
                neverError: true,
                fullResponse: true,
                responseFormat: "text",
              },
            },
          },
        },
      },
      {
        id: "3",
        name: "Respond",
        type: "n8n-nodes-base.respondToWebhook",
        typeVersion: 1.1,
        position: [400, 0],
        parameters: {
          respondWith: "text",
          responseBody: "hello",
          options: {
            responseHeaders: {
              entries: [
                { name: "Content-Type", value: "text/html; charset=utf-8" },
              ],
            },
          },
        },
      },
    ],
    connections: {},
  };
  const ctx = createContext(Buffer.from(JSON.stringify(doc)));
  const roleOf = (pointer) => {
    const field = ctx.fields.find(
      (item) => item.kind === "value" && item.pointer === pointer,
    );
    assert.ok(field, `expected scalar field at ${pointer}`);
    return classifyFieldRole(ctx, field);
  };

  assert.equal(roleOf("/nodes/0/parameters/path").role, "data_value");
  assert.equal(roleOf("/nodes/1/parameters/path").role, "data_value");
  assert.equal(
    roleOf("/nodes/2/parameters/options/response/response/responseFormat").role,
    "enum_or_selector",
  );
  assert.equal(
    roleOf("/nodes/3/parameters/options/responseHeaders/entries/0/name").role,
    "schema_key",
  );
  assert.equal(
    roleOf("/nodes/3/parameters/options/responseHeaders/entries/0/value").role,
    "data_value",
  );
  assert.equal(roleOf("/nodes/3/parameters/responseBody").role, "data_value");

  // Out-of-schema parameters on the wrong node type must remain unknown.
  const wrongSchemaDoc = {
    name: "Wrong schema test",
    nodes: [
      {
        id: "1",
        name: "Hook",
        type: "n8n-nodes-base.webhook",
        typeVersion: 2,
        position: [0, 0],
        parameters: { respondWith: "json" },
      },
      {
        id: "2",
        name: "Respond",
        type: "n8n-nodes-base.respondToWebhook",
        typeVersion: 1.1,
        position: [200, 0],
        parameters: { httpMethod: "POST", authentication: "none" },
      },
    ],
    connections: {},
  };
  const wrongCtx = createContext(Buffer.from(JSON.stringify(wrongSchemaDoc)));
  for (const ptr of [
    "/nodes/0/parameters/respondWith",
    "/nodes/1/parameters/httpMethod",
    "/nodes/1/parameters/authentication",
  ]) {
    const field = wrongCtx.fields.find(
      (item) => item.kind === "value" && item.pointer === ptr,
    );
    assert.ok(field);
    assert.equal(classifyFieldRole(wrongCtx, field).role, "unknown", ptr);
  }
});

test("#102: hasNoLoggingSurface suppresses code_log_* noise without weakening adversarial detection", () => {
  const cleanReportCode = [
    "const v = $input.first().json || {};",
    "const esc = s => String(s ?? '').replace(/&/g, '&amp;');",
    "const rawBody = v.body;",
    "const html = typeof rawBody === 'string' ? rawBody : '';",
    "const m = html.match(/<title>([^<]*)<\\/title>/i);",
    "const title = m ? m[1].trim() : '';",
    "const checks = [['Title', title.length > 0, title]].map(([name, ok, info]) => ({ name, ok, info }));",
    "return [{ json: { title: esc(title), okCount: checks.filter(c => c.ok).length } }];",
  ].join("\n");

  assert.equal(hasNoLoggingSurface(ast(cleanReportCode)), true);

  const doc = {
    name: "Clean report code",
    nodes: [
      {
        id: "1",
        name: "Hook",
        type: "n8n-nodes-base.webhook",
        typeVersion: 2,
        position: [0, 0],
        parameters: {
          path: "check",
          httpMethod: "GET",
          authentication: "headerAuth",
        },
      },
      {
        id: "2",
        name: "Build Report",
        type: "n8n-nodes-base.code",
        typeVersion: 2,
        position: [200, 0],
        parameters: { jsCode: cleanReportCode },
      },
    ],
    connections: {
      Hook: { main: [[{ node: "Build Report", type: "main", index: 0 }]] },
    },
  };
  const ctx = createContext(Buffer.from(JSON.stringify(doc)));
  const logs = buildValueFlow(ctx).inspectCodeLogs(
    ctx.nodeByName.get("Build Report").key,
    cleanReportCode,
  );
  assert.deepEqual(logs.arguments, []);
  assert.equal(
    logs.diagnostics.some(
      (code) =>
        code.startsWith("code_log_") ||
        code === "code_logging_scope_unresolved",
    ),
    false,
    JSON.stringify(logs.diagnostics),
  );

  const adversarial = [
    "console.log($json.token); return [];",
    "const fn = globalThis['console']['log']; fn($json.token); return [];",
    "const e = eval; e('console.log(1)'); return [];",
    "const o = { get x() { return 1; } }; return [o.x];",
    "const k = $json.key; return [obj[k]()];",
    "if ($json.bad) throw new Error($json.token); return [];",
    "return Promise.reject($json.token);",
    "return this.console;",
    "const f = $json.flag ? () => {} : external; f();",
    "function r(x) { return r(x); } r($json.token);",
    "const parseInt = 0; parseInt('10');",
    "const d = new Date('invalid').toJSON(); return d.value;",
    // Review Findings 1-4 bypasses:
    "const { constructor: F } = () => {}; F('console.log($json.token)')(); return [];",
    "const run = ({ constructor: F }) => F('console.log($json.token)')(); run(() => {}); return [];",
    "const [x = console.log($json.token)] = []; return [x];",
    "JSON.parse('{}', (k, [v = console.log($json.token)]) => v); return [];",
    "const o = {}; o.__defineGetter__('x', () => 1); return [o.x];",
    "let f; f = (x) => f(x); f($json.token); return [];",
    "let b; const a = (x) => b(x); b = (x) => a(x); a($json.token); return [];",
    "const f = (selfFn, x) => selfFn(selfFn, x); f(f, $json.token); return [];",
    "const fn = $input.first().json.fn; fn($json.token); return [];",
    "return JSON.parse($json.token);",
    // Unproven receiver or Symbol-hijackable method arguments must fail closed:
    "return $json.items.map(x => x);",
    "const logger = $json.logger; logger.trim($json.token); return [];",
    "return 'abc'.match($json.re);",
    "return 'abc'.replace($json.re, 'x');",
    "return 'abc'.startsWith($json.obj);",
    "return /^a/.test($json.obj);",
    "return JSON.stringify($json.token, $json.fn);",
    "const { $now: x } = $input.first().json; const s = typeof $now === 'string' ? $now : ''; return s.trim();",
  ];
  for (const source of adversarial) {
    assert.equal(hasNoLoggingSurface(ast(source)), false, source);
  }
  assert.equal(
    hasNoLoggingSurface(ast("return JSON.stringify($json.item, null, 2);")),
    true,
  );
  assert.equal(
    hasNoLoggingSurface(
      ast(
        "const title = 'ok'; const { title: t } = $input.first().json; return [title.trim(), t];",
      ),
    ),
    true,
  );

  // Unproven receiver call must retain code_log_call_unresolved in full flow.
  const unprovenReceiverSource = "return $json.items.map(x => x);";
  const unprovenDoc = {
    ...doc,
    nodes: [
      doc.nodes[0],
      {
        ...doc.nodes[1],
        parameters: { jsCode: unprovenReceiverSource },
      },
    ],
  };
  const unprovenCtx = createContext(Buffer.from(JSON.stringify(unprovenDoc)));
  const unprovenLogs = buildValueFlow(unprovenCtx).inspectCodeLogs(
    unprovenCtx.nodeByName.get("Build Report").key,
    unprovenReceiverSource,
  );
  assert.ok(
    unprovenLogs.diagnostics.includes("code_log_call_unresolved"),
    JSON.stringify(unprovenLogs.diagnostics),
  );

  const leakySource =
    "const fn = console['log']; fn($json.body.password); return [];";
  const leakyDoc = {
    ...doc,
    nodes: [
      doc.nodes[0],
      {
        ...doc.nodes[1],
        parameters: { jsCode: leakySource },
      },
    ],
  };
  const leakyCtx = createContext(Buffer.from(JSON.stringify(leakyDoc)));
  const leakyLogs = buildValueFlow(leakyCtx).inspectCodeLogs(
    leakyCtx.nodeByName.get("Build Report").key,
    leakySource,
  );
  assert.ok(leakyLogs.arguments.length > 0);
});

test("#102: code_log_abrupt_completion_limit is preserved when throws overflow in non-logging code", () => {
  const branches = Array.from(
    { length: 70 },
    (_, i) => `if ($json.f${i}) { const n = null; return n.p; }`,
  );
  const abruptSource = `${branches.join("\n")}\nreturn [];`;
  assert.equal(hasNoLoggingSurface(ast(abruptSource)), true);

  const doc = {
    name: "Abrupt completion limit",
    nodes: [
      {
        id: "1",
        name: "Hook",
        type: "n8n-nodes-base.webhook",
        typeVersion: 2.2,
        position: [0, 0],
        parameters: {
          path: "abrupt",
          httpMethod: "GET",
          authentication: "headerAuth",
        },
      },
      {
        id: "2",
        name: "Many Throws",
        type: "n8n-nodes-base.code",
        typeVersion: 2,
        position: [200, 0],
        parameters: { jsCode: abruptSource },
      },
    ],
    connections: {
      Hook: { main: [[{ node: "Many Throws", type: "main", index: 0 }]] },
    },
  };
  const ctx = createContext(Buffer.from(JSON.stringify(doc)));
  const logs = buildValueFlow(ctx).inspectCodeLogs(
    ctx.nodeByName.get("Many Throws").key,
    abruptSource,
  );
  assert.deepEqual(logs.arguments, []);
  assert.ok((logs.throws?.length ?? 0) > 0);
  assert.ok(
    logs.diagnostics.includes("code_log_abrupt_completion_limit"),
    JSON.stringify(logs.diagnostics),
  );
});

test("#102: screenCodeEffects accepts non-stateful literal RegExp.test on proven primitives only", () => {
  assert.equal(
    screenCodeEffects(
      ast("const s = String('abc'); return [{ json: { ok: /^a/i.test(s) } }];"),
    ).pureDataOnly,
    true,
  );
  assert.equal(
    screenCodeEffects(
      ast("const s = String('abc'); return [{ json: { ok: /^a/g.test(s) } }];"),
    ).pureDataOnly,
    false,
  );
  assert.equal(
    screenCodeEffects(
      ast("const o = {}; return [{ json: { ok: /^a/i.test(o) } }];"),
    ).pureDataOnly,
    false,
  );
});
