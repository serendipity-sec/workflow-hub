// Public definitions are data only. This never runs a workflow or calls a model.
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir, realpath } from "node:fs/promises";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import { fileURLToPath } from "node:url";

const ids = [
  23656, 23655, 23654, 23653, 23652, 23651, 23650, 23649, 23647, 23646, 23644,
  23643,
];
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const requireCondition = (value) => {
  if (!value) throw new Error("invalid_holdout_release");
};
const parse = (bytes) => {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("invalid_holdout_json");
  }
};
const object = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const digest = (value) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export async function loadHoldoutRelease(path, expectedHash) {
  const bytes = await readFile(path);
  requireCondition(digest(expectedHash) && hash(bytes) === expectedHash);
  const release = parse(bytes);
  requireCondition(release.status === "released_after_review");
  requireCondition(release.mode === "static_only" && release.modelCalls === 0);
  requireCondition(/^sha256:[a-f0-9]{64}$/.test(release.assessmentImage ?? ""));
  for (const field of ["reservation", "protocol", "sourceManifest"]) {
    requireCondition(object(release[field]) && digest(release[field].sha256));
    requireCondition(
      hash(await readFile(release[field].path)) === release[field].sha256,
    );
  }
  const reservation = parse(await readFile(release.reservation.path));
  requireCondition(JSON.stringify(reservation.ids) === JSON.stringify(ids));
  const source = parse(await readFile(release.sourceManifest.path));
  requireCondition(
    object(source.files) && Object.keys(source.files).length > 0,
  );
  requireCondition(
    typeof release.snapshot === "string" && isAbsolute(release.snapshot),
  );
  for (const [path, expected] of Object.entries(source.files)) {
    const full = resolve(release.snapshot, path);
    const within = relative(resolve(release.snapshot), full);
    requireCondition(
      !isAbsolute(path) &&
        within !== ".." &&
        !within.startsWith(".." + sep) &&
        !isAbsolute(within),
    );
    requireCondition(
      digest(expected) && hash(await readFile(full)) === expected,
    );
  }
  return { release, releaseSha256: expectedHash, ids: [...ids] };
}

export async function acquireHoldout(checked, output, fetcher = fetch) {
  const requested = resolve(output);
  // Resolve the existing parent before creating the one new directory. All
  // later writes use this canonical path, not an external-looking alias.
  const target = join(await realpath(dirname(requested)), basename(requested));
  const repository = await realpath(
    "C:/Users/andyw/Desktop/serendipity-sec/.runtime/workflow-hub-static-lambda-20261203",
  );
  const permitted = resolve(
    "C:/Users/andyw/Desktop/serendipity-sec/output/security-worker-static-completion-20261203/acquisition-once",
  );
  requireCondition(target === permitted);
  const within = relative(repository, target);
  requireCondition(
    within === ".." || within.startsWith(".." + sep) || isAbsolute(within),
  );
  // Exclusive directory reservation precedes all HTTP activity.
  await mkdir(target);
  await writeFile(
    join(target, "plan.json"),
    JSON.stringify({
      releaseSha256: checked.releaseSha256,
      ids: checked.ids,
      modelCalls: 0,
    }) + "\n",
    { flag: "wx" },
  );
  const rows = [];
  const deadline = performance.now() + 5 * 60_000;
  for (const id of checked.ids) {
    const sourceUrl = `https://api.n8n.io/templates/workflows/${id}`;
    const row = { id: String(id), sourceUrl, status: "unattempted" };
    const remaining = deadline - performance.now();
    if (remaining <= 0) {
      row.reason = "acquisition_deadline";
    } else {
      const signal = AbortSignal.timeout(
        Math.max(1, Math.min(20_000, Math.floor(remaining))),
      );
      let reader;
      try {
        const response = await fetcher(sourceUrl, {
          redirect: "error",
          signal,
          headers: { Accept: "application/json" },
        });
        row.httpStatus = response.status;
        if (!response.ok || !response.body) {
          await response.body?.cancel().catch(() => {});
          throw new Error("http_unavailable");
        }
        reader = response.body.getReader();
        const chunks = [];
        let size = 0;
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          size += value.length;
          if (size > 8 * 1024 * 1024) throw new Error("response_too_large");
          chunks.push(value);
        }
        const raw = Buffer.concat(chunks);
        row.responseSha256 = hash(raw);
        await writeFile(join(target, `${id}.response.json`), raw, {
          flag: "wx",
        });
        const data = parse(raw);
        requireCondition(String(data?.workflow?.id) === String(id));
        const workflow = data.workflow.workflow;
        requireCondition(
          object(workflow) &&
            Array.isArray(workflow.nodes) &&
            object(workflow.connections),
        );
        const input = Buffer.from(JSON.stringify(workflow) + "\n");
        row.path = join(target, `${id}.workflow.json`);
        await writeFile(row.path, input, { flag: "wx" });
        Object.assign(row, {
          status: "downloaded",
          sha256: hash(input),
          bytes: input.length,
          nodes: workflow.nodes.length,
        });
        // The raw response is private evidence for later lineage review. Its
        // author/name/description fields never enter this metadata receipt.
      } catch (error) {
        row.status = "unavailable";
        row.reason = signal.aborted
          ? "request_deadline"
          : ["response_too_large", "http_unavailable"].includes(error?.message)
            ? error.message
            : "request_or_definition_invalid";
      } finally {
        if (reader) await reader.cancel().catch(() => {});
      }
    }
    rows.push(row);
    await writeFile(
      join(target, `${id}.receipt.json`),
      JSON.stringify(row, null, 2) + "\n",
      { flag: "wx" },
    );
  }
  const receipt = {
    schemaVersion: "1.0.0",
    releaseSha256: checked.releaseSha256,
    retrievedAt: new Date().toISOString(),
    workflowExecution: "not_run",
    modelCalls: 0,
    automaticRetries: 0,
    rows,
  };
  await writeFile(
    join(target, "acquisition.json"),
    JSON.stringify(receipt, null, 2) + "\n",
    { flag: "wx" },
  );
  await writeFile(
    join(target, "inventory.json"),
    JSON.stringify(
      rows.filter((row) => row.status === "downloaded"),
      null,
      2,
    ) + "\n",
    { flag: "wx" },
  );
  return receipt;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    const [release, expectedHash, output, mode] = process.argv.slice(2);
    requireCondition(
      release && expectedHash && output && [undefined, "--plan"].includes(mode),
    );
    const checked = await loadHoldoutRelease(release, expectedHash);
    if (mode === "--plan")
      console.log(
        JSON.stringify({
          reserved: checked.ids.length,
          networkRequests: 0,
          modelCalls: 0,
        }),
      );
    else {
      const result = await acquireHoldout(checked, output);
      console.log(
        JSON.stringify({
          reserved: result.rows.length,
          downloaded: result.rows.filter((row) => row.status === "downloaded")
            .length,
          modelCalls: 0,
        }),
      );
    }
  } catch {
    // Paths, workflow text and transport error details can contain private data.
    console.error("holdout_acquisition_failed");
    process.exitCode = 1;
  }
}
