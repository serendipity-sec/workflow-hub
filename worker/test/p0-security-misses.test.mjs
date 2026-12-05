import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { analyzeStatic } from "../dist/analysis/static-engine.js";
import {
  ruleResultSchema,
  staticReportSchema,
} from "../dist/contracts/static-contract.js";
import { analyzeDefinitionRisks } from "../dist/rules/definition-risks.js";
import { localOrPrivateHost } from "../dist/rules/local-destination.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const node = (id, type, typeVersion = 1, parameters = {}) => ({
  id,
  name: id,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const context = (nodes, connections = {}) =>
  createContext(Buffer.from(JSON.stringify({ nodes, connections })));
const evidenceCodes = (rule) =>
  rule.findings.flatMap((finding) => finding.evidence.map((e) => e.code));
const diagCodes = (rule) => rule.diagnostics.map((d) => d.code);
const cleanScanner = {
  tool: "gitleaks",
  version: "8.30.1",
  status: "completed",
  findings: [],
};

test("P0-1: IPv6 private/ULA/link-local and metadata destinations match consistently without flagging public forms", () => {
  const mappedRule = (url) => {
    const ctx = context(
      [node("Input", "webhook", 2), node("HTTP", "httpRequest", 4.2, { url })],
      { Input: { main: [[{ node: "HTTP", type: "main", index: 0 }]] } },
    );
    return ruleResultSchema.parse(
      analyzeDefinitionRisks(ctx, buildValueFlow(ctx)).find(
        (r) => r.ruleId === "N8N_MAPPED_HTTP_DESTINATION",
      ),
    );
  };
  const ssrfRule = (url) => {
    const report = staticReportSchema.parse(
      analyzeStatic(
        Buffer.from(
          JSON.stringify({
            nodes: [
              node("Input", "webhook", 2),
              node("HTTP", "httpRequest", 4.2, { url }),
            ],
            connections: {
              Input: { main: [[{ node: "HTTP", type: "main", index: 0 }]] },
            },
          }),
        ),
        cleanScanner,
      ),
    );
    return report.rules.find((r) => r.ruleId === "N8N_HTTP_SSRF");
  };

  for (const url of [
    "https://[fd00::1]/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
    "http://[fec0::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://metadata.google.internal/computeMetadata/v1/",
  ]) {
    assert.ok(
      evidenceCodes(mappedRule(url)).includes(
        "http_local_or_private_destination_candidate",
      ),
      `mappedHttp should flag ${url}`,
    );
    assert.ok(
      evidenceCodes(ssrfRule(url)).includes("configured_nonpublic_destination"),
      `static-flow SSRF should flag ${url}`,
    );
  }

  for (const url of [
    "https://[2001:4860:4860::8888]/",
    "http://[fd::1]/",
    "https://example.com/",
  ]) {
    assert.equal(
      evidenceCodes(mappedRule(url)).includes(
        "http_local_or_private_destination_candidate",
      ),
      false,
      `mappedHttp should not flag public ${url}`,
    );
    assert.equal(
      evidenceCodes(ssrfRule(url)).includes("configured_nonpublic_destination"),
      false,
      `static-flow SSRF should not flag public ${url}`,
    );
  }
  assert.equal(localOrPrivateHost("[::ffff:808:808]"), false);
  assert.equal(localOrPrivateHost("[::ffff:7f00:1]"), true);
});

test("P0-2: dynamic URLs with fixed http:// prefix report plaintext_http_url alongside transport_url_unresolved", () => {
  const runTransport = (url) =>
    staticReportSchema
      .parse(
        analyzeStatic(
          Buffer.from(
            JSON.stringify({
              nodes: [
                node("Trigger", "manualTrigger"),
                node("HTTP", "httpRequest", 4.2, { url }),
              ],
              connections: {
                Trigger: { main: [[{ node: "HTTP", type: "main", index: 0 }]] },
              },
            }),
          ),
          cleanScanner,
        ),
      )
      .rules.find((r) => r.ruleId === "N8N_TRANSPORT_SETTINGS");

  const plaintext = runTransport(
    "=http://example.invalid/users/{{ $json.id }}",
  );
  assert.ok(evidenceCodes(plaintext).includes("plaintext_http_url"));
  assert.ok(diagCodes(plaintext).includes("transport_url_unresolved"));

  const withCreds = runTransport(
    "=http://user:pass@example.invalid/users/{{ $json.id }}",
  );
  assert.ok(evidenceCodes(withCreds).includes("plaintext_http_url"));
  assert.ok(
    evidenceCodes(withCreds).includes("url_contains_authentication_material"),
  );
  assert.ok(diagCodes(withCreds).includes("transport_url_unresolved"));

  const httpsDynamic = runTransport(
    "=https://example.invalid/users/{{ $json.id }}",
  );
  assert.equal(
    evidenceCodes(httpsDynamic).includes("plaintext_http_url"),
    false,
  );
  assert.ok(diagCodes(httpsDynamic).includes("transport_url_unresolved"));

  const hostSuffixDynamic = runTransport(
    "=http://example.com{{ $json.tld }}/x",
  );
  assert.equal(
    evidenceCodes(hostSuffixDynamic).includes("plaintext_http_url"),
    true,
  );
  assert.equal(
    evidenceCodes(runTransport("={{ $json.url }}")).includes(
      "plaintext_http_url",
    ),
    false,
  );
});

test("P0-3: bounded invalid/oversized JS observer retains $env?.API_KEY credential provenance into downstream HTTP", () => {
  for (const access of [
    "?.API_KEY",
    '?.["API_KEY"]',
    "?.default",
    ".API_KEY",
  ]) {
    const jsCode = `return [{ json: { k: String($env${access}) } }];\n// ${"a".repeat(70 * 1024)}\n`;
    const ctx = context(
      [
        node("Trigger", "manualTrigger"),
        node("Code", "code", 2, { jsCode }),
        node("Send", "httpRequest", 4.2, {
          method: "POST",
          url: "https://example.invalid/hook",
          sendBody: true,
          specifyBody: "json",
          jsonBody: "={{ JSON.stringify({ key: $json.k }) }}",
        }),
      ],
      {
        Trigger: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        Code: { main: [[{ node: "Send", type: "main", index: 0 }]] },
      },
    );
    const flow = buildValueFlow(ctx);
    const egress = analyzeExtendedSinks(ctx, flow).find(
      (r) => r.ruleId === "N8N_EXTENDED_OUTBOUND_DATA",
    );
    assert.ok(
      evidenceCodes(egress).includes("secret_candidate_transferred"),
      `Expected secret_candidate_transferred for $env${access}`,
    );
  }
});

test("P0-4: parameterExpressions emits parameter_expression_limit when expression cap is exceeded", () => {
  const manyParams = Object.fromEntries(
    Array.from({ length: 40 }, (_, i) => [`p${i}`, `={{ $json.field_${i} }}`]),
  );
  const ctx = context(
    [
      node("Hook", "webhook", 2.1, {}),
      node("Custom", "futureUnsupportedNode", 1, manyParams),
    ],
    { Hook: { main: [[{ node: "Custom", type: "main", index: 0 }]] } },
  );
  const flow = buildValueFlow(ctx);
  const customKey = ctx.nodes[1].key;
  const out = flow.output(customKey, "");
  assert.ok(out.diagnosticCodes.includes("parameter_expression_limit"));
  assert.ok(
    flow.diagnostics.some(
      (d) => d.nodeKey === customKey && d.code === "parameter_expression_limit",
    ),
  );
});

const python =
  process.env.PYTHON ?? (process.platform === "win32" ? "python" : "python3");
const helper = fileURLToPath(
  new URL("../tools/native-inspection.py", import.meta.url),
);

test("P0-5: deep Python attribute chains do not trigger RecursionError or drop downstream os.system findings", async () => {
  const chain = "a" + ".a".repeat(1200);
  const source = `_p = ${chain}\nimport os\nos.system(_json['cmd'])\n`;
  const { stdout } = await new Promise((resolve, reject) => {
    const child = execFile(
      python,
      [helper, "python"],
      { timeout: 20000, windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, out, errText) => {
        if (err) reject(new Error(`${err.message}\n${errText}`));
        else resolve({ stdout: out });
      },
    );
    child.stdin.end(JSON.stringify({ fields: [{ index: 0, value: source }] }));
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.status, "completed");
  const findingCodes = parsed.findings.map((f) => f.code);
  const diagnosticCodes = parsed.diagnostics.map((d) => d.code);
  assert.ok(findingCodes.includes("python_process_execution_call"));
  assert.ok(findingCodes.includes("python_external_input_shell_call"));
  assert.equal(diagnosticCodes.includes("python_parse_unavailable"), false);
});
