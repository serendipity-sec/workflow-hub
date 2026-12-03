import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

const validation = new URL("../validation/", import.meta.url);
const history = new URL("history/", validation);
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

function checksums() {
  const lines = readFileSync(new URL("SHA256SUMS", history), "utf8")
    .trimEnd()
    .split(/\r?\n/);
  const result = new Map();
  for (const line of lines) {
    const match = /^([a-f0-9]{64})  \.\.\/([a-z0-9.-]+\.json)$/.exec(line);
    assert.ok(match, `Invalid checksum entry: ${line}`);
    assert.ok(!result.has(match[2]), `Duplicate checksum: ${match[2]}`);
    result.set(match[2], match[1]);
  }
  return result;
}

test("historical records keep their original paths and bytes", () => {
  const savedHashes = checksums();
  assert.equal(savedHashes.size, 79, "Historical checksum list");
  for (const [name, expected] of savedHashes) {
    assert.equal(hash(readFileSync(new URL(name, validation))), expected, name);
  }
  assert.deepEqual(
    readFileSync(new URL("../fixtures/case-sha256.json", import.meta.url)),
    readFileSync(new URL("case-sha256.json", validation)),
    "Legacy corpus hash manifest must match the fixture copy",
  );
});

test("historical record references resolve to their recorded hashes", () => {
  const savedHashes = checksums();
  let references = 0;

  function verify(path, digest) {
    if (typeof path !== "string") return;
    const match = /^validation\/([^/]+\.json)$/.exec(path);
    if (!match) return;
    const actual = savedHashes.get(match[1]);
    assert.ok(actual, `Missing historical record: ${path}`);
    if (digest === undefined) return;
    assert.match(digest, /^[a-f0-9]{64}$/, `Invalid digest: ${path}`);
    assert.equal(actual, digest, path);
    references++;
  }

  function visit(value) {
    if (Array.isArray(value)) {
      for (const item of value) visit(item);
    } else if (value && typeof value === "object") {
      verify(value.path, value.sha256);
      for (const [key, item] of Object.entries(value)) {
        verify(key, item);
        if (key !== "path" && typeof item === "string") verify(item);
        visit(item);
      }
    }
  }

  for (const name of savedHashes.keys()) {
    visit(JSON.parse(readFileSync(new URL(name, validation), "utf8")));
  }
  assert.equal(references, 49, "Historical path and hash references");
});
