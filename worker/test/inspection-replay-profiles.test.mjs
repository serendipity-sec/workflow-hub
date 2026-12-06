import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  inspectionSchema,
  presentInspection,
} from "../dist/service/inspection.js";
import {
  buildServiceReport,
  serviceReportRenderingProfiles,
} from "../dist/service/service-report.js";
import { buildCoverageExplanation } from "../dist/service/coverage-causes.js";
import { llmReviewSchema } from "../dist/service/llm-review.js";
import { assessmentError } from "../dist/contracts/assessment-contract.js";

// Synthetic presentation golden, not an analyzer measurement. The original
// renderer/context came from 7fd7b09; the precision profile came from 572b07d.
// Input execution and real tools were not used to create this unit fixture.
const fixture = JSON.parse(
  await readFile(
    new URL("./fixtures/inspection-0.12.1-profiles.json", import.meta.url),
    "utf8",
  ),
);
assert.equal(
  createHash("sha256").update(JSON.stringify(fixture)).digest("hex"),
  "9586d0aac6aff02c2963a422e3242f88c60f8696015d8fd7721106d1292be985",
);
const saved = (profile) => ({
  inspectionVersion: "1.1.0",
  inputSha256: fixture.assessment.inputSha256,
  assessment: structuredClone(fixture.assessment),
  ...structuredClone(fixture.profiles[profile]),
});

test("both historical 0.12.1 inspection profiles replay without rewriting artifacts", () => {
  for (const profile of ["original", "precision"]) {
    const value = saved(profile);
    const before = JSON.stringify(value);
    assert.deepEqual(inspectionSchema.parse(value), value);
    assert.equal(JSON.stringify(value), before);
  }
  assert.equal(fixture.profiles.original.serviceReport.counts.findings, 4);
  assert.equal(fixture.profiles.precision.serviceReport.counts.findings, 2);
});

test("historical replay rejects tampered content and mismatched LLM profile bindings", () => {
  assert.notDeepEqual(
    fixture.profiles.original.llm.context,
    fixture.profiles.precision.llm.context,
  );
  for (const profile of ["original", "precision"]) {
    const changed = saved(profile);
    changed.serviceReport.findings[0].evidence[0].explanation =
      "Altered historical evidence";
    assert.equal(inspectionSchema.safeParse(changed).success, false);
    const crossed = saved(profile);
    crossed.llm = structuredClone(
      fixture.profiles[profile === "original" ? "precision" : "original"].llm,
    );
    assert.equal(inspectionSchema.safeParse(crossed).success, false);
  }
});

test("0.12.2 uses only the precision profile and rejects a legacy-shaped replacement", async () => {
  const assessment = {
    ...structuredClone(fixture.assessment),
    engineVersion: "0.12.2",
  };
  assert.deepEqual(serviceReportRenderingProfiles(assessment), ["precision"]);
  const fresh = await presentInspection(assessment, { enabled: false });
  assert.equal(fresh.serviceReport.counts.findings, 2);
  assert.equal(fresh.serviceReport.engineVersion, "0.12.2");
  assert.ok(inspectionSchema.safeParse(fresh).success);
  assert.throws(() => buildServiceReport(assessment, "original"));

  const replaced = { ...saved("original"), assessment };
  replaced.serviceReport.engineVersion = "0.12.2";
  replaced.llm.context.engineVersion = "0.12.2";
  assert.equal(inspectionSchema.safeParse(replaced).success, false);
});

test("released 0.12.0 keeps its original presentation instead of retroactive deduplication", () => {
  // Presentation-profile unit case, not a relabeled historical scanner run.
  const assessment = {
    ...structuredClone(fixture.assessment),
    engineVersion: "0.12.0",
  };
  assert.deepEqual(serviceReportRenderingProfiles(assessment), ["original"]);
  assert.equal(buildServiceReport(assessment).counts.findings, 4);
  assert.throws(() => buildServiceReport(assessment, "precision"));
  const replaced = { ...saved("precision"), assessment };
  replaced.serviceReport.engineVersion = "0.12.0";
  replaced.llm.context.engineVersion = "0.12.0";
  assert.equal(inspectionSchema.safeParse(replaced).success, false);
});

test("coverage explanations replay both saved 0.12.1 LLM profiles without changing artifacts", () => {
  for (const profile of ["original", "precision"]) {
    const value = saved(profile);
    const before = JSON.stringify(value);
    const result = buildCoverageExplanation(value.assessment, value.llm);
    const withoutLlm = buildCoverageExplanation(value.assessment);
    assert.equal(result.inputSha256, value.inputSha256);
    assert.equal(result.verdictChanged, false);
    assert.equal(result.workflowExecution, "not_run");
    assert.deepEqual(result.counts, withoutLlm.counts);
    assert.deepEqual(result.reasons, withoutLlm.reasons);
    assert.equal(JSON.stringify(value), before);
  }
});

test("coverage replay rejects altered contexts and unrelated assessment hashes", () => {
  for (const profile of ["original", "precision"]) {
    const value = saved(profile);
    const altered = structuredClone(value.llm);
    altered.context.references[0].description += " altered";
    altered.contextSha256 = createHash("sha256")
      .update(JSON.stringify(altered.context))
      .digest("hex");
    llmReviewSchema.parse(altered);
    assert.throws(
      () => buildCoverageExplanation(value.assessment, altered),
      /not bound/,
    );
    const other = assessmentError("f".repeat(64), "invalid_input");
    assert.throws(
      () => buildCoverageExplanation(other, value.llm),
      /not bound/,
    );
  }
});

test("coverage replay permits only the original 0.12.0 and precision 0.12.2 contexts", async () => {
  // Presentation-profile unit cases, not relabeled historical analyzer runs.
  for (const [engineVersion, rejectedProfile] of [
    ["0.12.0", "precision"],
    ["0.12.2", "original"],
  ]) {
    const assessment = {
      ...structuredClone(fixture.assessment),
      engineVersion,
    };
    const fresh = await presentInspection(assessment, { enabled: false });
    assert.doesNotThrow(() => buildCoverageExplanation(assessment, fresh.llm));
    const replacement = saved(rejectedProfile).llm;
    replacement.context.engineVersion = engineVersion;
    replacement.contextSha256 = createHash("sha256")
      .update(JSON.stringify(replacement.context))
      .digest("hex");
    llmReviewSchema.parse(replacement);
    assert.throws(
      () => buildCoverageExplanation(assessment, replacement),
      /not bound/,
    );
  }
});
