// Regression cases for #60 F4–F7 (follow-ups from the #19 review). Synthetic
// workflows only; nothing here runs workflow code or reaches the network.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
import { analyzeContent } from "../dist/rules/static-content.js";
import { analyzeDefinitionRisks } from "../dist/rules/definition-risks.js";
import { localOrPrivateHost } from "../dist/rules/local-destination.js";
import { analyzeStatic } from "../dist/analysis/static-engine.js";
import { staticReportSchema } from "../dist/contracts/static-contract.js";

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

const piiCodes = (text) => {
  const ctx = context([{ ...node("N", "noOp"), notes: text }]);
  const [, pii] = analyzeContent(ctx, {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  }).map((result) => ruleResultSchema.parse(result));
  return evidenceCodes(pii);
};

test("F4: relative asset paths with @ are not turned into emails", () => {
  for (const text of [
    'src="../assets/logo@2x.png"',
    "./icons/menu@3x.png",
    // A trailing sentence dot must not turn a path into a valid address.
    "assets/logo@2x.png.",
    "See ../assets/logo@2x.png.",
  ]) {
    assert.equal(piiCodes(text).includes("email_candidate"), false, text);
  }
});

test("F4: an email followed by sentence punctuation is still a PII candidate", () => {
  for (const text of [
    "Contact synthetic.person@example.com.",
    "Contact synthetic.person@example.com...",
    "Contact synthetic.person@example.com-",
    "Contact...synthetic.person@example.com",
  ]) {
    const ctx = context([{ ...node("N", "noOp"), notes: text }]);
    const [, pii] = analyzeContent(ctx, {
      tool: "gitleaks",
      version: "8.30.1",
      status: "completed",
      findings: [],
    }).map((result) => ruleResultSchema.parse(result));
    assert.ok(evidenceCodes(pii).includes("email_candidate"), text);
    assert.equal(JSON.stringify(pii).includes("synthetic.person"), false);
  }
});

const httpDestination = (url) => {
  const target = node("HTTP", "httpRequest", 4.2, { url });
  const ctx = context([node("Input", "webhook", 2), target], {
    Input: { main: [[{ node: "HTTP", type: "main", index: 0 }]] },
  });
  return analyzeDefinitionRisks(ctx, buildValueFlow(ctx))
    .map((result) => ruleResultSchema.parse(result))
    .find((rule) => rule.ruleId === "N8N_MAPPED_HTTP_DESTINATION");
};

test("F5: common bypass forms of local, private and metadata hosts are flagged", () => {
  for (const url of [
    "http://0.0.0.0/",
    "http://0/",
    "http://[::ffff:7f00:1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[fd00::1]/",
    "http://[fe80::1]/",
    "http://[::]/",
    "http://localhost./",
    "http://api.localhost/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://instance-data/latest/",
    "http://100.100.100.200/latest/meta-data/",
    "http://localhost../",
    "http://metadata.google.internal../",
  ]) {
    const rule = httpDestination(url);
    assert.ok(
      evidenceCodes(rule).includes(
        "http_local_or_private_destination_candidate",
      ),
      url,
    );
  }
});

test("F5: public hosts and lookalikes are not flagged", () => {
  for (const url of [
    "https://example.com/",
    "http://8.8.8.8/",
    "http://[2001:db8::1]/",
    "http://localhost.example.com/",
    "http://metadata.example.com/",
    "http://172.32.0.1/",
    "http://100.128.0.1/",
    // WHATWG drops leading zeros: these are 00fd::1, 00fc:: and 0fe8::1.
    "http://[fd::1]/",
    "http://[fc::]/",
    "http://[fe8::1]/",
  ]) {
    assert.equal(
      evidenceCodes(httpDestination(url)).includes(
        "http_local_or_private_destination_candidate",
      ),
      false,
      url,
    );
  }
  assert.equal(localOrPrivateHost("[::ffff:808:808]"), false);
  assert.equal(localOrPrivateHost("[::ffff:a00:1]"), true);
});

const python =
  process.env.PYTHON ?? (process.platform === "win32" ? "python" : "python3");
const helper = fileURLToPath(
  new URL("../tools/native-inspection.py", import.meta.url),
);
const inspectPython = async (source) => {
  const child = promisify(execFile)(python, [helper, "python"], {
    timeout: 20000,
    windowsHide: true,
    maxBuffer: 1024 * 1024,
  });
  child.child.stdin.end(
    JSON.stringify({ fields: [{ index: 0, value: source }] }),
  );
  return JSON.parse((await child).stdout);
};

const codesOf = (items) => items.map((item) => item.code);

test("F6: a deep attribute chain no longer drops the field's findings", async () => {
  // The #60 reproduction: about 1,200 levels used to raise RecursionError.
  const chain = "a" + ".a".repeat(1200);
  const result = await inspectPython(
    `_p = ${chain}\nimport os\nos.system(_json['c'])\n`,
  );
  const findings = codesOf(result.findings);
  const diagnostics = codesOf(result.diagnostics);
  assert.equal(result.status, "completed");
  assert.ok(findings.includes("python_process_execution_call"));
  assert.ok(findings.includes("python_external_input_shell_call"));
  assert.equal(diagnostics.includes("python_parse_unavailable"), false);
});

test("F6: a deep chain from an imported module still resolves its sink", async () => {
  const result = await inspectPython(
    `import subprocess
subprocess${".a".repeat(100)}.run(_json['c'], shell=True)
`,
  );
  assert.ok(
    codesOf(result.findings).includes("python_external_input_shell_call"),
  );
});

test("F6: source too deep to build an AST is a size limit, not a parse error", async () => {
  const result = await inspectPython(
    `_p = a${".a".repeat(5000)}\nimport os\nos.system(_json['c'])\n`,
  );
  const diagnostics = codesOf(result.diagnostics);
  assert.ok(diagnostics.includes("python_ast_limit"));
  assert.equal(diagnostics.includes("python_parse_unavailable"), false);
});

test("F6: ordinary module attribute calls still resolve", async () => {
  const result = await inspectPython(
    "import os.path as p\nimport subprocess\nsubprocess.run(_json['c'], shell=True)\n",
  );
  const findings = result.findings.map((finding) => finding.code);
  assert.ok(findings.includes("python_external_input_shell_call"));
});

test("F7: optional chaining on $env keeps the credential origin past the size limit", () => {
  for (const [access, path] of [
    ["?.API_KEY", "/env/API_KEY"],
    ['?.["API_KEY"]', "/env/API_KEY"],
    [".API_KEY", "/env/API_KEY"],
    // Reserved words are valid property names after `.` and `?.`.
    ["?.default", "/env/default"],
    [".default", "/env/default"],
  ]) {
    // The long comment pushes the source past the size limit, so only the token
    // observer sees it.
    const jsCode = `return [{ json: { x: String($env${access}) } }];\n// ${"x".repeat(70 * 1024)}\n`;
    const ctx = context(
      [node("Trigger", "manualTrigger"), node("Code", "code", 2, { jsCode })],
      { Trigger: { main: [[{ node: "Code", type: "main", index: 0 }]] } },
    );
    const key = ctx.nodes.find((item) => item.name === "Code").key;
    const value = buildValueFlow(ctx).output(key, "/x");
    assert.ok(
      value.origins.some(
        (origin) => origin.kind === "credential" && origin.fieldPath === path,
      ),
      access,
    );
    assert.ok(value.sensitivityClasses.includes("secret_candidate"), access);
  }
});

test("F5: the SSRF rule uses the same host check as the mapped-destination rule", () => {
  const ssrfCodes = (url) => {
    const report = staticReportSchema.parse(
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
        {
          tool: "gitleaks",
          version: "8.30.1",
          status: "completed",
          findings: [],
        },
      ),
    );
    return evidenceCodes(
      report.rules.find((rule) => rule.ruleId === "N8N_HTTP_SSRF"),
    );
  };
  assert.ok(
    ssrfCodes("http://metadata.google.internal/computeMetadata/v1/").includes(
      "configured_nonpublic_destination",
    ),
  );
  assert.equal(
    ssrfCodes("http://[fd::1]/").includes("configured_nonpublic_destination"),
    false,
  );
});
