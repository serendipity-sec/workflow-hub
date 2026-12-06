import assert from "node:assert/strict";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const moduleUrl = process.env.CODE_WRITE_PARTITIONS_MODULE
  ? pathToFileURL(resolve(process.env.CODE_WRITE_PARTITIONS_MODULE)).href
  : new URL("../dist/workflow/code-write-partitions.js", import.meta.url).href;
const {
  candidateWrite,
  maskCandidateWrites,
  candidateValuesAt,
  mapCandidateWrites,
  remapArrayWriteKeys,
} = await import(moduleUrl);

test("R123 a later spread omission cannot erase an earlier sensitive writer", () => {
  const secret = { origin: "earlier_secret" };
  const publicValue = { origin: "later_public" };
  const writes = [candidateWrite(secret), candidateWrite(publicValue, ["p"])];
  assert.deepEqual(candidateValuesAt(writes, "p"), [secret]);
  assert.deepEqual(candidateValuesAt(writes, "q"), [secret, publicValue]);
});

test("R123 an excluded sensitive source writer cannot contaminate an earlier public writer", () => {
  const publicValue = { origin: "earlier_public" };
  const secret = { origin: "excluded_source_secret" };
  const writes = [candidateWrite(publicValue), candidateWrite(secret, ["p"])];
  assert.deepEqual(candidateValuesAt(writes, "p"), [publicValue]);
  assert.deepEqual(candidateValuesAt(writes, "q"), [publicValue, secret]);
});

test("R123 heterogeneous partitions preserve exact origins independently", () => {
  const password = { origin: "password" };
  const token = { origin: "token" };
  const writes = [
    candidateWrite(password, ["p"]),
    candidateWrite(token, ["q"]),
  ];
  assert.deepEqual(candidateValuesAt(writes, "p"), [token]);
  assert.deepEqual(candidateValuesAt(writes, "q"), [password]);
  assert.deepEqual(candidateValuesAt(writes, "r"), [password, token]);
});

test("R123 a later unknown write does not revive a sensitive writer killed by a definite overwrite", () => {
  const secret = { origin: "old_secret" };
  const publicValue = { origin: "new_public" };
  const original = [candidateWrite(secret)];
  const overwritten = maskCandidateWrites(original, ["p"]);
  const later = [...overwritten, candidateWrite(publicValue)];
  assert.deepEqual(candidateValuesAt(later, "p"), [publicValue]);
  assert.deepEqual(candidateValuesAt(later, "q"), [secret, publicValue]);
  assert.deepEqual(candidateValuesAt(original, "p"), [secret]);
});

test("R123 masks are owned immutable snapshots while candidate values retain identity", () => {
  const sourceMask = new Set(["p"]);
  const value = { origin: "shared_value" };
  const write = candidateWrite(value, sourceMask);
  sourceMask.add("q");
  assert.deepEqual([...write.excludedKeys], ["p"]);
  assert.equal(write.value, value);
  assert.equal(Object.isFrozen(write), true);
  assert.equal(Object.isFrozen(write.excludedKeys), true);
  assert.equal(write.excludedKeys.add, undefined);
  const masked = maskCandidateWrites(Object.freeze([write]), ["q"]);
  assert.equal(masked[0].value, value);
  assert.deepEqual([...masked[0].excludedKeys], ["p", "q"]);
  assert.deepEqual([...write.excludedKeys], ["p"]);
  assert.notEqual(masked[0].excludedKeys, write.excludedKeys);
});

test("R123 mapping preserves each partition mask without sharing or dropping duplicate value identities", () => {
  const value = { origin: "shared" };
  const original = [candidateWrite(value, ["p"]), candidateWrite(value, ["q"])];
  const mapped = mapCandidateWrites(original, (item) => item);
  assert.equal(mapped.length, 2);
  assert.equal(mapped[0].value, value);
  assert.equal(mapped[1].value, value);
  assert.notEqual(mapped[0].excludedKeys, original[0].excludedKeys);
  assert.deepEqual(candidateValuesAt(mapped, "p"), [value]);
  assert.deepEqual(candidateValuesAt(mapped, "q"), [value]);
  assert.deepEqual(candidateValuesAt(mapped, "r"), [value, value]);
  const transformed = mapCandidateWrites(original, (item, index) => ({
    item,
    index,
  }));
  assert.equal(candidateValuesAt(transformed, "p")[0].index, 1);
});

test("R123 a later global strong overwrite filters all partitions without changing their own masks", () => {
  const writes = [
    candidateWrite("password", ["p"]),
    candidateWrite("token", ["q"]),
  ];
  const global = new Set(["r"]);
  assert.deepEqual(candidateValuesAt(writes, "r", global), []);
  assert.deepEqual(candidateValuesAt(writes, "p", global), ["token"]);
  assert.deepEqual(candidateValuesAt(writes, "r"), ["password", "token"]);
  assert.deepEqual([...global], ["r"]);
});

test("R123 array rest offsets only canonical source indices and drops named-property masks", () => {
  const value = { origin: "array_write" };
  const original = [
    candidateWrite(value, [
      "0",
      "2",
      "length",
      "p",
      "01",
      "1.0",
      "-0",
      "4294967294",
      "4294967295",
    ]),
  ];
  const rest = remapArrayWriteKeys(original, 1);
  assert.equal(rest[0].value, value);
  assert.deepEqual([...rest[0].excludedKeys], ["1", "4294967293"]);
  assert.deepEqual(candidateValuesAt(rest, "1"), []);
  assert.deepEqual(candidateValuesAt(rest, "0"), [value]);
  assert.deepEqual(candidateValuesAt(rest, "2"), [value]);
  assert.equal(original[0].excludedKeys.has("2"), true);
  assert.deepEqual(
    [...remapArrayWriteKeys(original, 0)[0].excludedKeys],
    ["0", "2", "4294967294"],
  );
  assert.equal(
    remapArrayWriteKeys(original, 4294967295)[0].excludedKeys,
    undefined,
  );
});

test("R123 array rest rejects impossible offsets without changing source partitions", () => {
  const writes = [candidateWrite("secret", ["0"])];
  for (const start of [-1, 0.5, Infinity, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => remapArrayWriteKeys(writes, start), RangeError);
  assert.deepEqual([...writes[0].excludedKeys], ["0"]);
});
