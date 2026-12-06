import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

test("the collector and its historical entry point produce the same sample", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "worker-public-collector-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const response = JSON.stringify({
    workflow: { workflow: { nodes: [], connections: {} } },
  });
  const preloader = join(directory, "mock-fetch.mjs");
  writeFileSync(
    preloader,
    `globalThis.fetch = async (url) => {
      if (url !== "https://api.n8n.io/templates/workflows/123") throw new Error("Unexpected URL");
      return { status: 200, body: [Buffer.from(${JSON.stringify(response)})] };
    };\n`,
  );

  const outputs = [];
  for (const [name, entry] of [
    ["current", "../scripts/collect-public-sample.mjs"],
    ["historical", "../validation/collect-public-sample.mjs"],
  ]) {
    const output = join(directory, name);
    const result = spawnSync(
      process.execPath,
      [
        "--import",
        pathToFileURL(preloader).href,
        fileURLToPath(new URL(entry, import.meta.url)),
        output,
        "123",
      ],
      { encoding: "utf8", timeout: 10_000 },
    );
    assert.equal(result.status, 0, result.stderr);
    const manifest = JSON.parse(readFileSync(join(output, "downloads.json")));
    assert.deepEqual(manifest.failures, []);
    assert.equal(manifest.samples.length, 1);
    delete manifest.retrievedAt;
    outputs.push({
      manifest,
      response: readFileSync(join(output, "123.response.json")),
      workflow: readFileSync(join(output, "123.workflow.json")),
    });
  }
  assert.deepEqual(outputs[0], outputs[1]);
  assert.deepEqual(JSON.parse(outputs[0].workflow), {
    nodes: [],
    connections: {},
  });
  assert.equal(
    outputs[0].manifest.samples[0].source,
    "https://api.n8n.io/templates/workflows/123",
  );
});
