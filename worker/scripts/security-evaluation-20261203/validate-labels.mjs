// Structural admission only. Does not inspect analyzer output or run any workflow.
import { readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
const ids = [
  "23656",
  "23655",
  "23654",
  "23653",
  "23652",
  "23651",
  "23650",
  "23649",
  "23647",
  "23646",
  "23644",
  "23643",
];
const hash = (b) => createHash("sha256").update(b).digest("hex");
const ok = (v, message) => {
  if (!v) throw new Error(message);
};
const [labelPath, acquisitionPath, expectedReleaseHash, output] =
  process.argv.slice(2);
ok(
  labelPath &&
    acquisitionPath &&
    output &&
    /^[0-9a-f]{64}$/.test(expectedReleaseHash || ""),
  "arguments",
);
const bytes = await readFile(labelPath),
  raw = await readFile(acquisitionPath);
const labels = JSON.parse(bytes),
  acquisition = JSON.parse(raw);
ok(
  acquisition.releaseSha256 === expectedReleaseHash &&
    acquisition.workflowExecution === "not_run" &&
    acquisition.modelCalls === 0,
  "acquisition provenance",
);
ok(
  labels.schemaVersion === "1.0.0" &&
    labels.releaseSha256 === expectedReleaseHash &&
    labels.acquisitionSha256 === hash(raw),
  "label provenance",
);
ok(
  labels.analyzerOutputsSeen === false &&
    typeof labels.reviewer === "string" &&
    labels.reviewer.trim().length > 0 &&
    !Number.isNaN(Date.parse(labels.frozenAt)),
  "blind declaration",
);
ok(
  Array.isArray(labels.rows) &&
    Array.isArray(acquisition.rows) &&
    labels.rows.length === 12 &&
    acquisition.rows.length === 12,
  "12 required",
);
const seen = new Set();
for (let i = 0; i < 12; i++) {
  const row = labels.rows[i],
    source = acquisition.rows[i];
  ok(String(row.id) === ids[i] && String(source.id) === ids[i], "order/id");
  const downloaded = source.status === "downloaded";
  ok(row.inputSha256 === (downloaded ? source.sha256 : null), "input hash");
  ok(
    [
      "eligible",
      "development_related",
      "holdout_related",
      "ambiguous",
      "unavailable",
    ].includes(row.lineage),
    "lineage",
  );
  ok(
    downloaded ? row.lineage !== "unavailable" : row.lineage === "unavailable",
    "admission",
  );
  ok(
    typeof row.lineageEvidence === "string" &&
      row.lineageEvidence.trim().length > 0 &&
      Array.isArray(row.propositions),
    "lineage evidence/propositions",
  );
  if (!downloaded)
    ok(row.propositions.length === 0, "missing input cannot be labelled");
  for (const p of row.propositions) {
    ok(
      typeof p.id === "string" &&
        /^[A-Za-z0-9_-]{1,100}$/.test(p.id) &&
        !seen.has(p.id),
      "proposition identity",
    );
    seen.add(p.id);
    ok(
      ["R", "N", "U"].includes(p.label) &&
        typeof p.pointer === "string" &&
        /^\/(?:[^~]|~[01])*$/.test(p.pointer),
      "label/pointer",
    );
    for (const key of [
      "targetType",
      "claim",
      "activation",
      "nodeVersion",
      "workflowEvidence",
      "uncertainty",
    ])
      ok(
        typeof p[key] === "string" && p[key].trim().length > 0,
        "missing " + key,
      );
    ok(
      Array.isArray(p.officialSources) && p.officialSources.length > 0,
      "official evidence required",
    );
    for (const sourceUrl of p.officialSources) {
      let u;
      try {
        u = new URL(sourceUrl);
      } catch {
        throw Error("source URL");
      }
      ok(
        u.protocol === "https:" &&
          ["docs.n8n.io", "github.com", "api.n8n.io"].includes(u.hostname),
        "source origin",
      );
      if (u.hostname === "github.com")
        ok(u.pathname.startsWith("/n8n-io/n8n/"), "official repository");
    }
  }
}
const receipt = {
  schemaVersion: "1.0.0",
  releaseSha256: expectedReleaseHash,
  acquisitionSha256: hash(raw),
  labelsSha256: hash(bytes),
  rows: 12,
  propositions: seen.size,
  reviewer: labels.reviewer,
  analyzerOutputsSeen: false,
  structuralOnly: true,
  semanticReviewRequired: true,
};
await writeFile(output, JSON.stringify(receipt, null, 2) + "\n", {
  flag: "wx",
});
console.log(
  JSON.stringify({
    rows: 12,
    propositions: seen.size,
    labelsSha256: receipt.labelsSha256,
    structuralOnly: true,
  }),
);
