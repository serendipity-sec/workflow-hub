// Run only after final release, blind label freeze and independent evidence review.
import { readFile, writeFile, mkdir, realpath } from "node:fs/promises";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";
import { createHash } from "node:crypto";
import { loadHoldoutRelease } from "./fetch-static-holdout.mjs";
const sha = (b) => createHash("sha256").update(b).digest("hex");
const ok = (x, m) => {
  if (!x) throw Error(m);
};
const [
  releasePath,
  releaseHash,
  labelsPath,
  labelReceiptPath,
  reviewPath,
  outPath,
] = process.argv.slice(2);
ok(/^[a-f0-9]{64}$/.test(releaseHash || "") && outPath, "arguments");
const root = resolve(
  "C:/Users/andyw/Desktop/serendipity-sec/output/security-worker-static-completion-20261203",
);
ok(
  resolve(outPath) === join(root, "analysis-once"),
  "fixed one-time output required",
);
// Recheck reservation, protocol, complete declared source manifest and snapshot
// against the same release before any acquisition body or analysis is opened.
const checked = await loadHoldoutRelease(releasePath, releaseHash);
const rel = checked.release;
ok(
  rel.status === "released_after_review" &&
    rel.mode === "static_only" &&
    rel.modelCalls === 0 &&
    /^sha256:[a-f0-9]{64}$/.test(rel.assessmentImage),
  "release",
);
const manifestBytes = await readFile(rel.sourceManifest.path);
ok(sha(manifestBytes) === rel.sourceManifest.sha256, "manifest");
const manifest = JSON.parse(manifestBytes);
const snapshot = await realpath(rel.snapshot);
for (const [name, expected] of Object.entries(manifest.files)) {
  const file = resolve(snapshot, name);
  ok(
    file.startsWith(
      snapshot +
        (/[\\/]$/.test(snapshot)
          ? ""
          : process.platform === "win32"
            ? "\\"
            : "/"),
    ),
    "path",
  );
  ok(sha(await readFile(file)) === expected, "snapshot hash");
}
const labelsBytes = await readFile(labelsPath),
  receipt = JSON.parse(await readFile(labelReceiptPath)),
  review = JSON.parse(await readFile(reviewPath));
ok(
  receipt.labelsSha256 === sha(labelsBytes) &&
    receipt.releaseSha256 === releaseHash &&
    receipt.structuralOnly === true,
  "label receipt",
);
ok(
  review.labelsSha256 === sha(labelsBytes) &&
    review.releaseSha256 === releaseHash &&
    review.independent === true &&
    review.analyzerOutputsSeen === false &&
    review.status === "evidence_review_passed" &&
    typeof review.reviewer === "string" &&
    review.reviewer.trim(),
  "independent review",
);
const labels = JSON.parse(labelsBytes);
ok(
  labels.rows.length === 12 &&
    review.reviewer.trim() !== labels.reviewer.trim(),
  "independent reviewer",
);
const acq = join(root, "acquisition-once");
const acquisitionBytes = await readFile(join(acq, "acquisition.json"));
ok(sha(acquisitionBytes) === receipt.acquisitionSha256, "acquisition");
const acquired = JSON.parse(acquisitionBytes);
await mkdir(outPath); // Durable reservation for the entire batch: no retries after failure.
await writeFile(
  join(outPath, "plan.json"),
  JSON.stringify({
    releaseSha256: releaseHash,
    labelsSha256: sha(labelsBytes),
    reviewSha256: sha(await readFile(reviewPath)),
    image: rel.assessmentImage,
    workflowExecution: "not_run",
    externalLlmCalls: 0,
    attempts: "at_most_one_per_id",
  }) + "\n",
  { flag: "wx" },
);
const { runAssessment } = await import(
  pathToFileURL(join(snapshot, "dist/runtime/assessment-runner.js")).href
);
const { assessmentReportSchema } = await import(
  pathToFileURL(join(snapshot, "dist/contracts/assessment-contract.js")).href
);
const safeCode = (value) =>
  typeof value === "string" && /^[a-z][a-z0-9_]{0,79}$/.test(value)
    ? value
    : null;
function reportReceipt(assessment) {
  const tools = {
    gitleaks: { completed: 0, error: 0 },
    native: { completed: 0, error: 0 },
    nativeDiagnosticCodes: [],
  };
  const codes = new Set();
  for (const file of assessment.files ?? []) {
    const scanner = file.tools.gitleaks;
    tools.gitleaks[scanner.status]++;
    for (const mode of file.tools.native.modes) {
      tools.native[mode.status]++;
      for (const item of mode.diagnostics) {
        const code = safeCode(item.code);
        if (code) codes.add(code);
      }
    }
  }
  tools.nativeDiagnosticCodes = [...codes].sort().slice(0, 256);
  return {
    assessmentStatus: assessment.status,
    assessmentCode:
      assessment.status === "error" ? safeCode(assessment.code) : null,
    assessmentPartial: assessment.status === "partial",
    toolStatus:
      tools.gitleaks.error + tools.native.error > 0
        ? "completed_with_errors"
        : assessment.status === "error"
          ? "not_completed"
          : "completed",
    tools,
  };
}
const rows = [];
for (let i = 0; i < 12; i++) {
  const a = acquired.rows[i],
    l = labels.rows[i];
  const row = {
    id: String(a.id),
    status: "not_analyzed",
    inputSha256: a.sha256 ?? null,
    lineage: l.lineage,
    assessmentStatus: null,
    assessmentCode: null,
    assessmentPartial: null,
    toolStatus: "not_run",
    tools: null,
  };
  if (a.status === "downloaded") {
    try {
      const bytes = await readFile(join(acq, `${a.id}.workflow.json`));
      ok(
        sha(bytes) === a.sha256 && l.inputSha256 === a.sha256,
        "input mismatch",
      );
      const assessment = assessmentReportSchema.parse(
        await runAssessment(bytes, undefined, {
          dockerExecutable:
            "C:/Program Files/Docker/Docker/resources/bin/docker.exe",
          image: rel.assessmentImage,
        }),
      );
      ok(
        assessment.inputSha256 === a.sha256 &&
          assessment.execution === "not_run",
        "report binding",
      );
      const report = Buffer.from(JSON.stringify(assessment, null, 2) + "\n");
      await writeFile(join(outPath, `${a.id}.assessment.json`), report, {
        flag: "wx",
      });
      Object.assign(row, reportReceipt(assessment));
      row.status = assessment.status === "error" ? "failed" : "completed";
      if (assessment.status === "error") row.reason = "assessment_error";
      row.reportSha256 = sha(report);
    } catch {
      row.status = "failed";
      row.reason = "analysis_or_binding_failed";
    }
  } else row.reason = "acquisition_unavailable";
  rows.push(row);
  await writeFile(
    join(outPath, `${a.id}.receipt.json`),
    JSON.stringify(row) + "\n",
    { flag: "wx" },
  );
}
await writeFile(
  join(outPath, "complete.json"),
  JSON.stringify(
    {
      releaseSha256: releaseHash,
      labelsSha256: sha(labelsBytes),
      image: rel.assessmentImage,
      workflowExecution: "not_run",
      externalLlmCalls: 0,
      rows,
    },
    null,
    2,
  ) + "\n",
  { flag: "wx" },
);
console.log(
  JSON.stringify({
    rows: rows.length,
    completed: rows.filter((x) => x.status === "completed").length,
    failed: rows.filter((x) => x.status === "failed").length,
    notAnalyzed: rows.filter((x) => x.status === "not_analyzed").length,
    externalLlmCalls: 0,
  }),
);
