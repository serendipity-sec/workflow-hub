// Authored synthetic prose only. Uses the real isolated pinned native pipeline;
// never executes a workflow, Code node, expression or remote service.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { open } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const worker = process.env.SECURITY_EVAL_WORKER;
const outputPath = process.env.SECURITY_EVAL_OUTPUT_FILE;
const image = process.argv[2];
assert.ok(
  worker && outputPath,
  "explicit worker and new output paths required",
);
assert.match(image ?? "", /^sha256:[a-f0-9]{64}$/);
const { runAssessment } = await import(
  pathToFileURL(worker + "/dist/runtime/assessment-runner.js")
);
const { createContext } = await import(
  pathToFileURL(worker + "/dist/workflow/static-context.js")
);
const { nativeCandidateTrace } = await import(
  pathToFileURL(worker + "/dist/runtime/native-inspection.js")
);
const cases = [
  { id: "unicode", prefix: "😀한 ", suffix: " lives in London." },
  { id: "distinct_occurrences", prefix: "😀한 ", suffix: " met John Smith." },
  {
    id: "overlap",
    prefix: "😀한 " + "word ".repeat(3240),
    suffix: " " + "word ".repeat(4000),
  },
  {
    id: "split_boundary",
    prefix: "😀한 " + "word ".repeat(3274) + "x ".repeat(3),
    suffix: " " + "word ".repeat(4000),
  },
];
const doc = {
  nodes: cases.map(({ id, prefix, suffix }) => ({
    id,
    name: id,
    type: "n8n-nodes-base.stickyNote",
    typeVersion: 1,
    parameters: { content: prefix + "John Smith" + suffix },
  })),
  connections: {},
};
const bytes = Buffer.from(JSON.stringify(doc));
const context = createContext(bytes);
const artifact = await open(outputPath, "wx");
const output = {
  schemaVersion: "1.0.0",
  kind: "authored_native_boundary_conformance",
  image,
  inputSha256: createHash("sha256").update(bytes).digest("hex"),
  originalWorkflowExecuted: false,
  externalProviderCalls: 0,
  status: "running",
  cases: [],
};
await artifact.writeFile(JSON.stringify(output) + "\n");
try {
  const report = await runAssessment(bytes, undefined, {
    dockerExecutable: process.env.SECURITY_EVAL_DOCKER ?? "docker",
    image,
  });
  assert.equal(report.execution, "not_run");
  assert.notEqual(report.status, "error");
  const native = report.files[0].tools.native;
  const nlp = native.modes.find((mode) => mode.mode === "nlp");
  assert.equal(nlp?.status, "completed");
  output.versions = nlp.versions;
  const trace = nativeCandidateTrace(context, native);
  for (const [index, entry] of cases.entries()) {
    const pointer = `/nodes/${index}/parameters/content`;
    const field = context.fields.find(
      (candidate) =>
        candidate.kind === "value" && candidate.pointer === pointer,
    );
    // Service locations may intentionally point to the parameter container;
    // native scalar offsets are anchored to fieldIndex, not that display path.
    const matches = trace.filter(
      (candidate) => candidate.fieldIndex === field.index,
    );
    const start = entry.prefix.length,
      end = start + "John Smith".length;
    const expected = [...field.value.matchAll(/John Smith/gu)].map((match) => [
      match.index,
      match.index + match[0].length,
    ]);
    const overlappingPeople = matches.filter(
      (candidate) =>
        candidate.code === "nlp_person_candidate" &&
        expected.some(
          ([left, right]) =>
            candidate.startUtf16 < right && candidate.endUtf16 > left,
        ),
    );
    const exact = overlappingPeople.filter((candidate) =>
      expected.some(
        ([left, right]) =>
          candidate.startUtf16 === left && candidate.endUtf16 === right,
      ),
    );
    const keys = matches.map(
      (candidate) =>
        `${candidate.code}:${candidate.startUtf16}:${candidate.endUtf16}`,
    );
    const codes = nlp.diagnostics
      .filter(
        (item) => item.fieldIndex === field.index || item.fieldIndex === null,
      )
      .map((item) => item.code);
    output.cases.push({
      id: entry.id,
      expectedStartUtf16: start,
      expectedEndUtf16: end,
      expectedPersonCount: expected.length,
      matchedExpectedCount: expected.filter(([left, right]) =>
        exact.some(
          (candidate) =>
            candidate.startUtf16 === left && candidate.endUtf16 === right,
        ),
      ).length,
      observedPersonSpans: overlappingPeople.map((candidate) => [
        candidate.startUtf16,
        candidate.endUtf16,
      ]),
      exactPersonCount: exact.length,
      overlappingPersonCount: overlappingPeople.length,
      duplicateSpanCount: keys.length - new Set(keys).size,
      outsideEnglishProfileRecorded: codes.includes(
        "nlp_language_outside_profile",
      ),
      chunkProfileRecorded: codes.includes("nlp_chunked_text_profile"),
    });
  }
  output.status = output.cases.every(
    (entry) =>
      entry.exactPersonCount === entry.expectedPersonCount &&
      entry.matchedExpectedCount === entry.expectedPersonCount &&
      entry.overlappingPersonCount === entry.expectedPersonCount &&
      entry.duplicateSpanCount === 0 &&
      entry.outsideEnglishProfileRecorded &&
      (["unicode", "distinct_occurrences"].includes(entry.id) ||
        entry.chunkProfileRecorded),
  )
    ? "passed"
    : "failed";
} catch {
  output.status = "execution_or_contract_failed";
} finally {
  await artifact.truncate(0);
  await artifact.write(JSON.stringify(output, null, 2) + "\n", 0, "utf8");
  await artifact.close();
}
console.log(JSON.stringify(output));
assert.equal(output.status, "passed", "native_boundary_conformance_failed");
