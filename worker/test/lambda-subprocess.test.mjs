import test from "node:test";
import assert from "node:assert/strict";
import { runIsolatedAnalysis } from "../dist/lambda/subprocess.js";
import { assessmentError } from "../dist/contracts/assessment-contract.js";
import { compareAssessment } from "../dist/assessment/assessment-compare.js";

test("Lambda child preserves comparison failure semantics without tools or external calls", async () => {
  const before = assessmentError("a".repeat(64), "invalid_input");
  const after = assessmentError("b".repeat(64), "invalid_input");
  const result = await runIsolatedAnalysis(
    { kind: "assessment_comparison", before, after },
    new AbortController().signal,
  );
  assert.deepEqual(result.comparison, compareAssessment(before, after));
});

test("Lambda child refuses cancelled and oversized analysis before spawning", async () => {
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    runIsolatedAnalysis(
      { kind: "security_scan", bytes: Buffer.from("{}") },
      controller.signal,
    ),
    /analysis_cancelled/,
  );
  await assert.rejects(
    runIsolatedAnalysis(
      { kind: "security_scan", bytes: Buffer.alloc(256 * 1024 + 1) },
      new AbortController().signal,
    ),
    /input_limit/,
  );
});

test("Lambda child reports malformed workflow as failed assessment, not safe", async () => {
  const result = await runIsolatedAnalysis(
    { kind: "security_scan", bytes: Buffer.from("invalid-json") },
    new AbortController().signal,
  );
  assert.equal(result.inspection.assessment.status, "error");
  assert.equal(result.inspection.llm.status, "unavailable");
  assert.equal(result.versions.engineVersion, "0.12.4");
  assert.equal(result.inspection.assessment.boundary.isolationVerified, false);
});
