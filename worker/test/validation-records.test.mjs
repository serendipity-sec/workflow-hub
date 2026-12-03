import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";

const validation = new URL("../validation/", import.meta.url);
const history = new URL("history/", validation);
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

function rootLinks(markdown, extension) {
  return [...markdown.matchAll(/\]\(\.\.\/([^/)]+)\)/g)]
    .map((match) => match[1])
    .filter((name) => extension.test(name))
    .sort();
}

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

test("historical records and entry points remain indexed at their original paths", () => {
  const entries = readdirSync(validation, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name);
  const jsonFiles = entries.filter((name) => name.endsWith(".json")).sort();
  const scriptFiles = entries
    .filter((name) => /\.(mjs|py|sh)$/.test(name))
    .sort();
  const indexedRecords = rootLinks(
    readFileSync(new URL("README.md", history), "utf8"),
    /\.json$/,
  );
  const indexedScripts = rootLinks(
    readFileSync(new URL("entrypoints.md", history), "utf8"),
    /\.(mjs|py|sh)$/,
  );
  const savedHashes = checksums();

  assert.deepEqual(indexedRecords, jsonFiles, "Historical record index");
  assert.deepEqual(indexedScripts, scriptFiles, "Validation script index");
  assert.deepEqual([...savedHashes.keys()].sort(), jsonFiles, "Checksum list");
  for (const [name, expected] of savedHashes) {
    assert.equal(hash(readFileSync(new URL(name, validation))), expected, name);
  }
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
