// Fixed synthetic text only, passed as data to the isolated native pipeline.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { writeFile } from "node:fs/promises";
const root =
  process.env.SECURITY_EVAL_ROOT ??
  (await import("node:url")).fileURLToPath(
    new URL("../../..", import.meta.url),
  );
const worker = process.env.SECURITY_EVAL_WORKER ?? root + "/worker";
const image = process.argv[2];
assert.match(image ?? "", /^sha256:[a-f0-9]{64}$/);
const { runAssessment } = await import(
  pathToFileURL(worker + "/dist/runtime/assessment-runner.js")
);
const { createContext } = await import(
  pathToFileURL(worker + "/dist/workflow/static-context.js")
);
const { nativeCandidateTrace, analyzeNativeInspection } = await import(
  pathToFileURL(worker + "/dist/runtime/native-inspection.js")
);
const node = (name, type, parameters, typeVersion) => ({
  id: name,
  name,
  type: "n8n-nodes-base." + type,
  typeVersion,
  parameters,
});
const pad = "word ".repeat(3220);
const doc = {
  nodes: [
    node(
      "Product",
      "stickyNote",
      { content: "Configure Pinecone API integration." },
      1,
    ),
    node(
      "Person",
      "stickyNote",
      { content: "Contact Pinecone about your account." },
      1,
    ),
    node(
      "Mixed",
      "stickyNote",
      {
        content:
          "Configure Pinecone API integration. Contact John Smith at john.smith@example.test.",
      },
      1,
    ),
    node(
      "Code",
      "code",
      {
        mode: "runOnceForEachItem",
        jsCode: "const a='John\\u0020Smith'; const b='Jane Doe';",
      },
      2,
    ),
    node(
      "Data",
      "set",
      {
        assignments: {
          assignments: [
            {
              id: "a",
              name: "payload",
              type: "string",
              value: '{"person":"John\\u0020Smith"}',
            },
          ],
        },
      },
      3.4,
    ),
    node(
      "Unicode",
      "stickyNote",
      { content: "😀한 John Smith lives in London." },
      1,
    ),
    node("Chunk", "stickyNote", { content: pad + " John Smith " + pad }, 1),
    node(
      "Http",
      "httpRequest",
      {
        url: "https://example.test/",
        queryParameters: {
          parameters: [{ name: "lang", value: "John Smith" }],
        },
      },
      4.2,
    ),
  ],
  connections: {},
};
const input = Buffer.from(JSON.stringify(doc));
const context = createContext(input);
const report = await runAssessment(input, undefined, {
  dockerExecutable: process.env.SECURITY_EVAL_DOCKER ?? "docker",
  image,
});
assert.equal(report.execution, "not_run");
assert.notEqual(report.status, "error");
const native = report.files[0].tools.native;
const traces = nativeCandidateTrace(context, native).map((x) => ({
  pointer: x.location.pointer,
  code: x.code,
  startUtf16: x.startUtf16,
  endUtf16: x.endUtf16,
  analysis: x.analysis,
}));
const rules = analyzeNativeInspection(context, native).map((x) => ({
  ruleId: x.ruleId,
  findings: x.findings.map((f) => ({
    pointer: f.location.pointer,
    evidence: f.evidence.map((e) => e.code),
  })),
  diagnostics: x.diagnostics.map((d) => ({
    pointer: d.location.pointer,
    code: d.code,
  })),
}));
const output = {
  image,
  status: report.status,
  nativeStatus: native.modes.map((m) => ({
    mode: m.mode,
    status: m.status,
    versions: m.versions,
  })),
  traces,
  rules,
};
await writeFile(
  process.env.SECURITY_EVAL_OUTPUT_FILE ??
    (process.env.SECURITY_EVAL_OUTPUT ??
      root + "/output/security-worker-improvements-20261202") +
      "/native-synthetic-probe.json",
  JSON.stringify(output, null, 2) + "\n",
  { flag: "wx" },
);
console.log(JSON.stringify(output));
